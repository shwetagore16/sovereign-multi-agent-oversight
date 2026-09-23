"""
PRUTL gateway replay guard (issue P1-SEC-04).

Enforces request freshness and single-use nonce validation:
1. Max clock skew: 60 seconds.
2. Nonce deduplication: atomic cache with automatic expiration.
"""

import time
from typing import Dict, Optional
import threading
from fastapi import HTTPException, status

MAX_CLOCK_SKEW_SECONDS = 60.0


class ReplayGuard:
    """In-memory thread-safe replay protection with automatic time-based purging."""

    def __init__(self, max_skew_seconds: float = MAX_CLOCK_SKEW_SECONDS):
        self.max_skew = max_skew_seconds
        self._seen_nonces: Dict[str, float] = {}
        self._lock = threading.Lock()
        self._last_cleanup = time.time()

    def validate(
        self,
        request_timestamp: Optional[float],
        nonce: Optional[str],
    ) -> None:
        """
        Validates timestamp freshness and non-duplicate nonce if supplied.
        If neither is supplied (legacy/test mode), validation passes.
        """
        now = time.time()

        if request_timestamp is not None:
            if abs(now - request_timestamp) > self.max_skew:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail=f"Request timestamp rejected: clock skew ({abs(now - request_timestamp):.1f}s) "
                           f"exceeds {self.max_skew:.0f}s tolerance window.",
                    headers={"WWW-Authenticate": 'Bearer error="invalid_timestamp"'},
                )

        if nonce is not None:
            with self._lock:
                # Periodic cleanup of expired nonces (older than 2 * max_skew)
                if now - self._last_cleanup > 30.0:
                    cutoff = now - (self.max_skew * 2)
                    expired = [k for k, ts in self._seen_nonces.items() if ts < cutoff]
                    for k in expired:
                        del self._seen_nonces[k]
                    self._last_cleanup = now

                if nonce in self._seen_nonces:
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail="Replay attack detected: duplicate request nonce presented.",
                    )
                self._seen_nonces[nonce] = now

    def reset(self) -> None:
        """Clear cache (for test isolation)."""
        with self._lock:
            self._seen_nonces.clear()


replay_guard = ReplayGuard()
