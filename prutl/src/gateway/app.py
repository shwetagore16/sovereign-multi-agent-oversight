"""
PRUTL gateway — the endpoint agents call before acting (issue #14, #15).

POST /authorize authenticates the caller's JWT with auth.jwt.verify_token
(HMAC signature + iss/aud/exp, plus a live Postgres check that the agent is
still 'active'), then answers the (action, resource) question by POSTing it to
the Open Policy Agent data API (gateway.opa). OPA's policy root returns a real
boolean: the `prutl` package is queried at /v1/data/prutl/allow and its
`result` is accepted only when it is literally a bool.

FAIL-CLOSED:
  • If OPA cannot produce a literal boolean — /authorize returns 200 with
    decision "deny" and reason "policy engine unavailable".
  • If the synchronous audit write fails — /authorize returns 200 with
    decision "deny" and reason "audit log unavailable".
  Both are explicit, audited denials, never 500s a caller might retry.
  The NATS publish is attempted in EVERY outcome (success, policy-engine
  failure, audit failure): one output channel failing must never silence the
  other. It stays fire-and-forget (BackgroundTask), so a dead NATS never
  blocks (or fails) /authorize.

RATE LIMITING (#19):
  • Before OPA is consulted, an in-process token bucket per agent_id decides
    whether this request may proceed. The budget is PRUTL_RATE_LIMIT_PER_MINUTE
    (default 60) unless the agent has an admin-set override (#18 /throttle).
  • When the bucket is empty /authorize returns 200 with decision "throttled"
    and reason "rate limit exceeded" — still audited, still fired to NATS.

ADMIN API (#18):
  • POST /admin/agents/{id}/suspend|reinstate|revoke|throttle — authenticated
    with a shared PRUTL_ADMIN_API_KEY presented in the X-Admin-Key header.
    Every action is audit-logged synchronously; an audit-write failure means
    the action is NOT applied (503, fail-closed).

HTTP semantics:
  401 Unauthorized — missing/malformed Authorization header, token fails
                     signature/claims, or subject is not a registered agent
  403 Forbidden   — registered agent but not 'active' (revoked/suspended).
                     The refusal is ALWAYS audit-logged synchronously first
                     (decision "deny", reason "agent is not active (<status>)");
                     if that audit write fails the refusal becomes a 503
                     (fail-closed — a refusal with no record is not returned).
  500             — PRUTL not configured to verify JWTs (PRUTL_JWT_SIGNING_KEY)
  503             — audit write failed on the 403 path (fail-closed)
  Otherwise       200 with a decision of allow/deny/throttled in the body
"""

import asyncio
import logging
import os
import secrets
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
import sys
from uuid import UUID

# Ensure prutl/src and shared are in sys.path for direct execution
_current_dir = Path(__file__).resolve().parent
_src_dir = _current_dir.parent
_prutl_dir = _src_dir.parent
_repo_root = _prutl_dir.parent

for p in [str(_src_dir), str(_prutl_dir), str(_repo_root / "shared"), str(_repo_root)]:
    if p not in sys.path:
        sys.path.insert(0, p)

from dotenv import load_dotenv
from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.concurrency import run_in_threadpool

from audit.log import AuditLogUnavailableError, log_decision
from auth.jwt import (
    AgentNotActiveError,
    JWTConfigError,
    TokenVerificationError,
    verify_token,
)
from auth.jwt import (
    AgentNotFoundError as JwtAgentNotFoundError,
)
from gateway import events, opa, opa_client
from gateway.replay import replay_guard
from identity.registry import (
    AgentNotFoundError as RegistryAgentNotFoundError,
)
from identity.registry import (
    AgentStatusTransitionError,
    lookup,
    reinstate,
    revoke,
    suspend,
)
from ratelimit import limiter as rate_limiter
from ratelimit import set_override as set_rate_override

load_dotenv(Path(__file__).resolve().parents[2] / ".env")

logger = logging.getLogger("prutl.gateway")

ADMIN_KEY_ENV = "PRUTL_ADMIN_API_KEY"
ADMIN_KEY_HEADER = "X-Admin-Key"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """
    Startup/shutdown wiring.

    Startup: push policy.rego to OPA (retried with backoff), do an initial rule
    sync, start the periodic rule-sync loop, and connect NATS.
    Policy and rule syncs never raise — a failure only logs, leaving the gateway
    fail-closed.
    """
    try:
        from identity import db as identity_db
        identity_db.init_schema()
        logger.info("PostgreSQL database schema and roles initialized successfully.")
    except Exception as exc:
        logger.warning("Database schema initialization skipped or failed: %s", exc)

    rules_loop = asyncio.create_task(opa_client.sync_rules_loop())
    await events.connect()
    await opa_client.push_policy()
    await opa_client.sync_rules()
    try:
        yield
    finally:
        rules_loop.cancel()
        await asyncio.gather(rules_loop, return_exceptions=True)
        await events.disconnect()


app = FastAPI(
    title="PRUTL Gateway",
    description=(
        "Authorization gateway for the sovereign multi-agent oversight system. "
        "Agents present a short-lived JWT (auth module, issue #13) and ask "
        "whether a specific action on a resource is allowed — answered by OPA "
        "(issue #15), audit-logged (#16), and published to NATS (#17)."
    ),
    version="0.5.0",
    lifespan=lifespan,
)


class Decision(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    THROTTLED = "throttled"


class AuthorizeRequest(BaseModel):
    """What the agent wants to do."""

    model_config = ConfigDict(extra="forbid")

    action: str = Field(min_length=1, examples=["read"])
    resource: str = Field(min_length=1, examples=["documents/internet_facing"])
    context: dict = Field(
        default_factory=dict,
        description="Arbitrary request context (e.g. approval_granted); forwarded to OPA verbatim.",
        examples=[{"approval_granted": True}],
    )


class AuthorizeResponse(BaseModel):
    """The authorization decision, shaped for the audit module (#16)."""

    model_config = ConfigDict(extra="forbid")

    agent_id: UUID
    resource: str
    action: str
    decision: Decision
    timestamp: datetime
    policy_id: str | None = None
    reason: str | None = None


def _extract_bearer_token(authorization: str | None) -> str:
    """Parses 'Authorization: Bearer <token>' into the raw JWT or 401s."""
    if authorization is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Authorization header; expected 'Bearer <token>'.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    parts = authorization.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Malformed Authorization header; expected 'Bearer <token>'.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return parts[1].strip()


def _authenticate(authorization: str):
    """Validates the Bearer JWT, mapping auth errors to HTTP status codes.

    AgentNotActiveError is deliberately NOT converted here: the /authorize
    route audits the refusal before returning the 403 (fail-closed).
    """
    token = _extract_bearer_token(authorization)
    try:
        return verify_token(token)
    except TokenVerificationError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token verification failed: bad signature, expired, or invalid claims.",
            headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
        ) from exc
    except JwtAgentNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token subject is no longer a registered agent.",
            headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
        ) from exc
    except JWTConfigError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="PRUTL is not configured to verify tokens; check PRUTL_JWT_SIGNING_KEY.",
        ) from exc


@app.get("/health")
def health() -> dict[str, str]:
    """Liveness probe for orchestrators / docker healthchecks."""
    return {"status": "ok"}


# ---------------------------------------------------------------------------
# Identity & Auth API (issue #12, #13) — challenge, registration, token
# ---------------------------------------------------------------------------

@app.post("/identity/challenge")
def get_identity_challenge() -> dict[str, str]:
    """Generates an Ed25519 registration challenge for an agent."""
    from identity.registry import generate_challenge
    return {"challenge": generate_challenge()}


@app.post("/identity/register")
def register_agent(request_data: dict) -> dict:
    """Registers a new agent with verified Ed25519 proof of possession."""
    from identity.models import RegisterRequest
    from identity.registry import register
    req = RegisterRequest(**request_data)
    record = register(req)
    return record.model_dump(mode="json")


@app.post("/auth/challenge")
def get_auth_challenge(payload: dict) -> dict:
    """Requests a short-lived authentication challenge for token issuance."""
    from auth.jwt import request_auth_challenge
    agent_id = UUID(str(payload["agent_id"]))
    challenge_record = request_auth_challenge(agent_id)
    return challenge_record.model_dump(mode="json")


@app.post("/auth/token")
def issue_agent_token(payload: dict) -> dict:
    """Exchanges a signed auth challenge for an active JWT bearer token."""
    from auth.jwt import TokenRequest, issue_token
    token_req = TokenRequest(**payload)
    token_record = issue_token(token_req)
    return token_record.model_dump(mode="json")


# ---------------------------------------------------------------------------
# Admin API (issue #18) — suspend / throttle / revoke / reinstate
# ---------------------------------------------------------------------------

class ThrottleRequest(BaseModel):
    """Per-agent rate-limit override (requests per minute); used by #19."""

    model_config = ConfigDict(extra="forbid")

    requests_per_minute: int = Field(ge=1, le=1_000_000, examples=[60])


def _require_admin_key(
    x_admin_key: str | None = Header(default=None, alias="X-Admin-Key"),
) -> None:
    """
    Shared admin API key (PRUTL_ADMIN_API_KEY), presented in X-Admin-Key.
    Constant-time comparison. Missing config -> 500 (admin API disabled);
    missing/wrong key -> 401.
    """
    expected = os.getenv(ADMIN_KEY_ENV, "")
    if not expected:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"{ADMIN_KEY_ENV} is not configured; the admin API is disabled.",
        )
    if not x_admin_key or not secrets.compare_digest(x_admin_key.strip(), expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing X-Admin-Key.",
            headers={"WWW-Authenticate": "ApiKey"},
        )


def _parse_admin_agent_id(raw: str) -> UUID:
    try:
        return UUID(raw)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid agent_id: {raw!r}",
        ) from exc


async def _audit_admin_action(agent_id: UUID, action: str, resource: str) -> None:
    """
    Synchronous, fail-closed audit for an admin action: if the audit write
    fails the action is NOT applied (503), mirroring the /authorize contract.
    """
    payload = AuthorizeResponse(
        agent_id=agent_id,
        resource=resource,
        action=action,
        decision=Decision.ALLOW,
        timestamp=datetime.now(timezone.utc),
        policy_id=None,
    )
    try:
        await run_in_threadpool(log_decision, payload)
    except AuditLogUnavailableError as exc:
        logger.error("Admin audit write failed (fail-closed): %s", exc)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Audit log unavailable; admin action not applied (fail-closed).",
        ) from exc


def _admin_lookup(agent_id: UUID):
    """Lookup helper mapping an unknown agent to 404 for the admin routes."""
    try:
        return lookup(agent_id)
    except (JwtAgentNotFoundError, RegistryAgentNotFoundError) as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No registered agent with agent_id: {agent_id}",
        ) from exc


@app.post("/admin/agents/{agent_id}/suspend", dependencies=[Depends(_require_admin_key)])
async def admin_suspend(agent_id: str) -> dict:
    agent_uuid = _parse_admin_agent_id(agent_id)
    _admin_lookup(agent_uuid)
    await _audit_admin_action(agent_uuid, "admin.suspend", f"agents/{agent_uuid}")
    try:
        return _record_to_dict(suspend(agent_uuid))
    except AgentStatusTransitionError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc


@app.post("/admin/agents/{agent_id}/reinstate", dependencies=[Depends(_require_admin_key)])
async def admin_reinstate(agent_id: str) -> dict:
    agent_uuid = _parse_admin_agent_id(agent_id)
    _admin_lookup(agent_uuid)
    await _audit_admin_action(agent_uuid, "admin.reinstate", f"agents/{agent_uuid}")
    try:
        return _record_to_dict(reinstate(agent_uuid))
    except AgentStatusTransitionError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc


@app.post("/admin/agents/{agent_id}/revoke", dependencies=[Depends(_require_admin_key)])
async def admin_revoke(agent_id: str) -> dict:
    agent_uuid = _parse_admin_agent_id(agent_id)
    _admin_lookup(agent_uuid)
    await _audit_admin_action(agent_uuid, "admin.revoke", f"agents/{agent_uuid}")
    return _record_to_dict(revoke(agent_uuid))


@app.post("/admin/agents/{agent_id}/throttle", dependencies=[Depends(_require_admin_key)])
async def admin_throttle(agent_id: str, body: ThrottleRequest) -> dict:
    agent_uuid = _parse_admin_agent_id(agent_id)
    _admin_lookup(agent_uuid)
    await _audit_admin_action(agent_uuid, "admin.throttle", f"agents/{agent_uuid}")
    set_rate_override(agent_uuid, body.requests_per_minute)
    rate_limiter.reset_agent(agent_uuid)
    return {
        "agent_id": str(agent_uuid),
        "requests_per_minute": body.requests_per_minute,
    }


def _record_to_dict(record) -> dict:
    return record.model_dump(mode="json")


async def _deny_policy_unavailable(
    *,
    agent_id: UUID,
    action: str,
    resource: str,
    background_tasks: BackgroundTasks,
) -> AuthorizeResponse:
    """
    Explicit audited deny when the policy engine cannot produce a decision.

    Audit is best-effort here (synchronous, but a failure does NOT flip the
    reason — the real problem is the policy engine, not the audit log).
    """
    response = AuthorizeResponse(
        agent_id=agent_id,
        resource=resource,
        action=action,
        decision=Decision.DENY,
        timestamp=datetime.now(timezone.utc),
        policy_id=None,
        reason="policy engine unavailable",
    )
    try:
        await run_in_threadpool(log_decision, response)
    except Exception as exc:  # noqa: BLE001
        logger.error("Audit write failed for policy-engine deny: %s", exc)
    background_tasks.add_task(events.publish_decision, response)
    return response


def _not_active_reason(agent_status) -> str:
    """Human-readable reason for the audit row on the inactive-agent path."""
    if agent_status is None:
        return "agent is not active"
    value = agent_status.value if hasattr(agent_status, "value") else agent_status
    return f"agent is not active ({value})"


@app.post("/authorize", response_model=AuthorizeResponse, responses={401: {}, 403: {}, 500: {}, 503: {}})
async def authorize(
    request: AuthorizeRequest,
    background_tasks: BackgroundTasks,
    authorization: str | None = Header(default=None),
    x_request_timestamp: float | None = Header(default=None, alias="X-Request-Timestamp"),
    x_request_nonce: str | None = Header(default=None, alias="X-Request-Nonce"),
) -> AuthorizeResponse:
    """
    The endpoint agents call before acting (issue #14/#15).

    Auth is 401/403. A registered-but-inactive agent (revoked/suspended) gets a
    403 that is ALWAYS audit-logged first: an explicit deny row (reason "agent
    is not active (<status>)") is written synchronously, fail-closed — if the
    audit write fails the caller gets a 503 instead of an unrecorded refusal.
    OPA failure is 200+deny+reason. The audit write is synchronous on the
    critical path; the NATS publish is scheduled as a background task in EVERY
    branch (success, OPA unavailable, audit unavailable, inactive agent) after
    the response is built.
    """
    replay_guard.validate(x_request_timestamp, x_request_nonce)

    try:
        agent = await run_in_threadpool(_authenticate, authorization)
    except AgentNotActiveError as exc:
        denied = AuthorizeResponse(
            agent_id=exc.agent_id,
            resource=request.resource,
            action=request.action,
            decision=Decision.DENY,
            timestamp=datetime.now(timezone.utc),
            policy_id=None,
            reason=_not_active_reason(exc.status),
        )
        try:
            await run_in_threadpool(log_decision, denied)
        except AuditLogUnavailableError as exc2:
            logger.error("Audit log write failed for inactive-agent deny (fail-closed): %s", exc2)
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Audit log unavailable; refusal not recorded (fail-closed).",
            ) from exc2
        background_tasks.add_task(events.publish_decision, denied)
        # Returning the response (not raising) keeps FastAPI's BackgroundTasks
        # attached, so the NATS deny event is still published.
        return JSONResponse(
            status_code=status.HTTP_403_FORBIDDEN,
            content={"detail": "Agent is not active (revoked or suspended)."},
        )

    # #19 rate limiting — BEFORE OPA: no point asking the policy engine for a
    # request that is about to be throttled. The throttle decision is a real,
    # audited decision like any other.
    if not rate_limiter.allow(agent.sub):
        throttled = AuthorizeResponse(
            agent_id=agent.sub,
            resource=request.resource,
            action=request.action,
            decision=Decision.THROTTLED,
            timestamp=datetime.now(timezone.utc),
            policy_id=None,
            reason="rate limit exceeded",
        )
        try:
            await run_in_threadpool(log_decision, throttled)
        except AuditLogUnavailableError as exc:
            logger.error("Audit log write failed for throttled request (fail-closed): %s", exc)
            denied = AuthorizeResponse(
                agent_id=agent.sub,
                resource=request.resource,
                action=request.action,
                decision=Decision.DENY,
                timestamp=datetime.now(timezone.utc),
                policy_id=None,
                reason="audit log unavailable",
            )
            background_tasks.add_task(events.publish_decision, denied)
            return denied
        background_tasks.add_task(events.publish_decision, throttled)
        return throttled

    try:
        allowed = await opa.evaluate(
            agent_id=agent.sub,
            role=agent.role,
            action=request.action,
            resource=request.resource,
            context=request.context,
        )
    except (opa.OpaUnavailableError, opa.OpaMisconfiguredError) as exc:
        logger.warning("Policy engine could not decide (%s): %s", type(exc).__name__, exc)
        return await _deny_policy_unavailable(
            agent_id=agent.sub,
            action=request.action,
            resource=request.resource,
            background_tasks=background_tasks,
        )

    response = AuthorizeResponse(
        agent_id=agent.sub,
        resource=request.resource,
        action=request.action,
        decision=Decision.ALLOW if allowed else Decision.DENY,
        timestamp=datetime.now(timezone.utc),
        policy_id=None,
    )

    # Synchronous audit — fail-closed: if the write fails, deny the request.
    try:
        await run_in_threadpool(log_decision, response)
    except AuditLogUnavailableError as exc:
        logger.error("Audit log write failed (fail-closed): %s", exc)
        denied = AuthorizeResponse(
            agent_id=agent.sub,
            resource=request.resource,
            action=request.action,
            decision=Decision.DENY,
            timestamp=datetime.now(timezone.utc),
            policy_id=None,
            reason="audit log unavailable",
        )
        background_tasks.add_task(events.publish_decision, denied)
        return denied

    background_tasks.add_task(events.publish_decision, response)
    return response