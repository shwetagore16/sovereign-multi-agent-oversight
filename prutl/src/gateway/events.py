"""
PRUTL NATS event publisher (issue #17).

Every /authorize decision is also published to the `prutl.decisions` subject,
so KALKI and the sandbox agents can subscribe to the real-time event stream
(shared Event schema lives in shared/schemas/event.py).

Design contract:
  - The gateway's FastAPI lifespan calls connect() at startup and
    disconnect() at shutdown; both are safe no-ops that also survive a
    missing/unreachable broker (connect logs and leaves the client None).
  - publish_decision() is fire-and-forget from the caller's point of view it
    is scheduled as a BackgroundTask AFTER the HTTP response is built, so a
    dead NATS never blocks (or fails) /authorize. Failures surface as
    NatsUnavailableError, which the ASGI server logs, not the agent.
"""

import json
import logging
import os
from typing import TYPE_CHECKING

import nats

if TYPE_CHECKING:
    from gateway.app import AuthorizeResponse

SUBJECT = "prutl.decisions"
NATS_URL_ENV = "PRUTL_NATS_URL"
DEFAULT_NATS_URL = "nats://localhost:4222"

logger = logging.getLogger("prutl.events")

_client = None


class NatsUnavailableError(Exception):
    """NATS is not connected or the publish failed (never raised to the agent)."""


def get_nats_url() -> str:
    """NATS broker URL from PRUTL_NATS_URL, defaulting to the local instance."""
    return os.getenv(NATS_URL_ENV, DEFAULT_NATS_URL)


async def connect(url: str | None = None) -> None:
    """
    Connects the shared NATS client (called by the FastAPI lifespan).

    If the broker is unreachable at startup, logs a warning and leaves the
    client disconnected rather than crashing the gateway — /authorize keeps
    serving and audit still records every decision.
    """
    global _client
    try:
        _client = await nats.connect(url or get_nats_url(), connect_timeout=1, max_reconnect_attempts=2)
    except Exception as exc:  # noqa: BLE001
        logger.warning("NATS connection failed (%s); decisions will not be published", exc)
        _client = None


async def disconnect() -> None:
    """Drains and closes the shared NATS client (FastAPI shutdown)."""
    global _client
    if _client is None:
        return
    try:
        await _client.drain()
    finally:
        await _client.close()
        _client = None


async def publish_decision(payload: "AuthorizeResponse") -> None:
    """
    Publishes one decision to `prutl.decisions` as JSON bytes.

    Runs inside a FastAPI BackgroundTask, after the agent's response has been
    built. Raises NatsUnavailableError on any failure; the gateway never
    propagates that to the caller (the response is already on the wire).
    """
    if _client is None:
        raise NatsUnavailableError("not connected; decisions are not being published (PRUTL_NATS_URL?)")
    data = payload.model_dump_json().encode("utf-8")
    try:
        await _client.publish(SUBJECT, data)
    except Exception as exc:
        raise NatsUnavailableError(f"publish to {SUBJECT} failed: {exc}") from exc


def _serialize_payload(payload: "AuthorizeResponse") -> bytes:
    """Standalone JSON bytes for the decision event (testable without NATS)."""
    return payload.model_dump_json().encode("utf-8")


def decode_event(data: bytes) -> dict:
    """Parses a published decision event back into a dict (test helper)."""
    return json.loads(data.decode("utf-8"))