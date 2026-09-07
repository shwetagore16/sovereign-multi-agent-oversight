"""
PRUTL OPA client — policy lifecycle (issue #15 + fail-closed critical fix).

Keeps the decision engine loaded and up to date:
  - push_policy(): PUT policy.rego to OPA at /v1/policies/prutl_authorize,
    retried with exponential backoff so a slow-to-start OPA gets its policy as
    soon as it is ready (called from the FastAPI lifespan).
  - sync_rules():   GET {POLICYIQ_URL}/rules?status=active and PUT the JSON
    array as-is to OPA's data API at /v1/data/prutl/rules. Runs on startup and
    then on an interval (PRUTL_RULES_SYNC_SECONDS, default 30). If PolicyIQ is
    unreachable we log a warning and keep whatever rules were last
    successfully synced — we never wipe existing data on a failed fetch.

These are infrastructure functions: failures are logged, the process keeps
running, and the gateway's evaluate() fails CLOSED (explicit deny) until the
engine can actually produce a real boolean decision.
"""

import asyncio
import logging
import os
from pathlib import Path

import httpx

OPA_URL_ENV = "PRUTL_OPA_URL"
DEFAULT_OPA_URL = "http://localhost:8181"
POLICYIQ_URL_ENV = "POLICYIQ_URL"
DEFAULT_POLICYIQ_URL = "http://localhost:8000"
RULES_SYNC_SECONDS_ENV = "PRUTL_RULES_SYNC_SECONDS"
DEFAULT_RULES_SYNC_SECONDS = 30

POLICY_ID = "prutl_authorize"
POLICY_PATH = "/v1/policies/" + POLICY_ID
RULES_PATH = "/v1/data/prutl/rules"
AUTHORIZE_PATH = "/v1/data/prutl/allow"

POLICY_FILE = Path(__file__).with_name("policy.rego")
CLIENT_TIMEOUT_SECONDS = 3.0

logger = logging.getLogger("prutl.opa_client")


def get_opa_url() -> str:
    """Base OPA URL (protocol://host:port) from PRUTL_OPA_URL."""
    return os.getenv(OPA_URL_ENV, DEFAULT_OPA_URL).rstrip("/")


def get_policyiq_url() -> str:
    """Base PolicyIQ URL (protocol://host:port) from POLICYIQ_URL."""
    return os.getenv(POLICYIQ_URL_ENV, DEFAULT_POLICYIQ_URL).rstrip("/")


def get_rules_sync_seconds() -> int:
    return int(os.getenv(RULES_SYNC_SECONDS_ENV, str(DEFAULT_RULES_SYNC_SECONDS)))


def _load_policy(policy_text: str | None = None) -> str:
    return (policy_text if policy_text is not None else POLICY_FILE.read_text()).strip()


async def push_policy(
    url: str | None = None,
    policy_text: str | None = None,
    max_attempts: int = 5,
    retry_delay: float = 1.0,
) -> None:
    """
    PUTs policy.rego to OPA /v1/policies/prutl_authorize.

    Retries with exponential backoff (retry_delay * 2**attempt) while OPA is
    unreachable, then logs a clear failure. Never raises: a policy that cannot
    be pushed keeps the gateway fail-closed (deny) via OpaMisconfiguredError.
    """
    base = (url or get_opa_url()).rstrip("/")
    policy = _load_policy(policy_text)
    target = base + POLICY_PATH
    last_error = None
    for attempt in range(1, max_attempts + 1):
        try:
            async with httpx.AsyncClient(timeout=CLIENT_TIMEOUT_SECONDS) as client:
                response = await client.put(
                    target,
                    content=policy,
                    headers={"Content-Type": "text/plain"},
                )
                response.raise_for_status()
            logger.info("OPA policy %s pushed to %s", POLICY_ID, target)
            return
        except httpx.HTTPError as exc:
            last_error = exc
            if attempt < max_attempts:
                await asyncio.sleep(retry_delay * (2 ** (attempt - 1)))
    logger.error(
        "OPA policy push failed after %d attempt(s) to %s: %r",
        max_attempts,
        target,
        last_error,
    )


async def sync_rules(policyiq_url: str | None = None, opa_url: str | None = None) -> None:
    """
    Mirrors ACTIVE rules from PolicyIQ into OPA's data doc /v1/data/prutl/rules.

    GET {POLICYIQ_URL}/rules?status=active; on success PUT the JSON array as-is.
    On any failure (PolicyIQ down, non-JSON, OPA rejected) log a warning and
    keep the last successfully synced rules — the OPA data doc is only ever
    replaced by a good fetch, never wiped by a bad one.
    """
    piq_url = (policyiq_url or get_policyiq_url()).rstrip("/") + "/rules?status=active"
    target = (opa_url or get_opa_url()).rstrip("/") + RULES_PATH
    try:
        async with httpx.AsyncClient(timeout=CLIENT_TIMEOUT_SECONDS) as client:
            rules_response = await client.get(piq_url)
            rules_response.raise_for_status()
            rules = rules_response.json()
            push_response = await client.put(target, json=rules)
            push_response.raise_for_status()
        logger.info("Synced %d ACTIVE rule(s) to OPA (%s)", len(rules), target)
    except httpx.HTTPError as exc:
        logger.warning(
            "Rule sync failed (%r) from %s; keeping last successfully synced rules in OPA",
            exc,
            piq_url,
        )
    except ValueError as exc:
        logger.warning(
            "Rule sync failed: non-JSON response from %s (%r); keeping previous rules", piq_url, exc
        )


async def sync_rules_loop(interval_seconds: int | None = None) -> None:
    """
    Periodic background sync of ACTIVE rules into OPA. Cancellable by the
    FastAPI lifespan teardown. The initial sync runs in the lifespan itself;
    this loop only re-syncs at each interval.
    """
    interval = interval_seconds or get_rules_sync_seconds()
    while True:
        await asyncio.sleep(interval)
        await sync_rules()