"""
PRUTL rate limiting (issue #19) — in-process token bucket per agent_id.

No external service: each gateway process keeps one RateLimiter instance.
The default per-agent budget is PRUTL_RATE_LIMIT_PER_MINUTE (default 60).
An individual agent can be given an override (higher or lower) through the #18
admin API (POST /admin/agents/{agent_id}/throttle), persisted in the
agent_rate_limits table and applied instead of the default.

Token bucket: capacity == limit, refill == limit tokens per 60 s (continuous).
allow() consumes one token when one is available; the caller decides what
happens to a request whose token is denied (the gateway answers 'throttled').
"""

import logging
import os
import time

from identity import db

logger = logging.getLogger("prutl.ratelimit")

RATE_LIMIT_ENV = "PRUTL_RATE_LIMIT_PER_MINUTE"
DEFAULT_RATE_LIMIT = 60

_OVERRIDES_TABLE = "agent_rate_limits"
_OVERRIDES_COLUMNS = "agent_id, requests_per_minute, updated_at"


def get_default_limit() -> int:
    """Read and validate PRUTL_RATE_LIMIT_PER_MINUTE; falls back to the default."""
    raw = os.getenv(RATE_LIMIT_ENV, "")
    if raw:
        try:
            value = int(raw)
            if value >= 1:
                return value
        except ValueError:
            pass
        logger.warning(
            "%s=%r is not a positive integer; using default %d",
            RATE_LIMIT_ENV,
            raw,
            DEFAULT_RATE_LIMIT,
        )
    return DEFAULT_RATE_LIMIT


def get_override(agent_id) -> int | None:
    """
    Per-agent override from agent_rate_limits, or None if the agent has none.

    Best-effort: a failed lookup degrades to "no override" (default limit),
    never to a hard error — the limiter is a valve, not an authorization gate.
    """
    try:
        conn = db.connect()
        try:
            row = conn.execute(
                f"SELECT requests_per_minute FROM {_OVERRIDES_TABLE} WHERE agent_id = %s",
                (str(agent_id),),
            ).fetchone()
        finally:
            conn.close()
        return row[0] if row else None
    except Exception as exc:  # noqa: BLE001
        logger.warning("rate-limit override lookup failed for %s: %s", agent_id, exc)
        return None


def set_override(agent_id, requests_per_minute: int) -> None:
    """Persist (upsert) a per-agent rate-limit override. Raises on DB failure."""
    conn = db.connect()
    try:
        conn.execute(
            f"INSERT INTO {_OVERRIDES_TABLE} ({_OVERRIDES_COLUMNS}) "
            f"VALUES (%s, %s, now()) "
            f"ON CONFLICT (agent_id) DO UPDATE SET "
            f"requests_per_minute = EXCLUDED.requests_per_minute, "
            f"updated_at = now()",
            (str(agent_id), requests_per_minute),
        )
        conn.commit()
    finally:
        conn.close()


class RateLimiter:
    """
    In-process token bucket keyed by agent_id. Safety: the gateway runs a single
    asyncio event loop and allow() is fully synchronous (no await inside), so a
    plain dict is race-free here. Tests can build a fresh instance or reset().
    """

    def __init__(self, default_limit: int | None = None):
        self.default_limit = default_limit if default_limit is not None else get_default_limit()
        self._buckets: dict[str, list] = {}

    def reset(self) -> None:
        """Clear every bucket (test isolation / manual reset)."""
        self._buckets.clear()

    def reset_agent(self, agent_id) -> None:
        """Drop one agent's bucket (e.g. right after an admin throttle change)."""
        self._buckets.pop(str(agent_id), None)

    def limit_for(self, agent_id) -> int:
        """Effective limit: admin override if present, else the configured default."""
        override = get_override(agent_id)
        if override is not None:
            return override
        return int(os.getenv(RATE_LIMIT_ENV, self.default_limit))

    def allow(self, agent_id) -> bool:
        """True if the agent may proceed (one token available), else False."""
        limit = max(1, self.limit_for(agent_id))
        now = time.monotonic()
        key = str(agent_id)
        tokens, last = self._buckets.get(key, (float(limit), now))
        elapsed = now - last
        if elapsed > 0:
            tokens = min(float(limit), tokens + elapsed * (limit / 60.0))
        if tokens >= 1.0:
            self._buckets[key] = (tokens - 1.0, now)
            return True
        self._buckets[key] = (tokens, now)
        return False


limiter = RateLimiter()