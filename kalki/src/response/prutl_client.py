"""
PRUTL Admin API client (issue #25, master plan §13.4).

Communicates with PRUTL's administrative endpoints using the X-Admin-Key header
to apply mitigation controls (throttle, suspend, revoke) to rogue or compromised agents.
"""

import logging
from typing import Any, Dict, Optional
from uuid import UUID
import httpx

from src.config import settings

logger = logging.getLogger("kalki.prutl_client")


class PrutlAdminClient:
    """Async HTTP client for PRUTL administration actions."""

    def __init__(
        self,
        base_url: Optional[str] = None,
        admin_key: Optional[str] = None,
        timeout: float = 5.0,
    ) -> None:
        self.base_url = (base_url or settings.prutl_admin_url).rstrip("/")
        self.admin_key = admin_key or settings.prutl_admin_key
        self.timeout = timeout

    def _headers(self) -> Dict[str, str]:
        return {
            "X-Admin-Key": self.admin_key,
            "Content-Type": "application/json",
        }

    async def throttle(self, agent_id: UUID, requests_per_minute: int = 5) -> Dict[str, Any]:
        """Requests PRUTL to install a stricter rate limit for the agent."""
        url = f"{self.base_url}/admin/agents/{agent_id}/throttle"
        payload = {"requests_per_minute": requests_per_minute}
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            res = await client.post(url, json=payload, headers=self._headers())
            res.raise_for_status()
            logger.info("Throttled agent %s to %d RPM", agent_id, requests_per_minute)
            return res.json()

    async def suspend(self, agent_id: UUID) -> Dict[str, Any]:
        """Requests PRUTL to mark the agent inactive (failing closed)."""
        url = f"{self.base_url}/admin/agents/{agent_id}/suspend"
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            res = await client.post(url, headers=self._headers())
            res.raise_for_status()
            logger.warning("Suspended agent %s via PRUTL admin API", agent_id)
            return res.json()

    async def revoke(self, agent_id: UUID) -> Dict[str, Any]:
        """Requests PRUTL to permanently revoke credentials for the agent."""
        url = f"{self.base_url}/admin/agents/{agent_id}/revoke"
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            res = await client.post(url, headers=self._headers())
            res.raise_for_status()
            logger.error("Revoked agent %s credentials via PRUTL admin API", agent_id)
            return res.json()

    async def reinstate(self, agent_id: UUID) -> Dict[str, Any]:
        """Reinstates a suspended agent back to active status."""
        url = f"{self.base_url}/admin/agents/{agent_id}/reinstate"
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            res = await client.post(url, headers=self._headers())
            res.raise_for_status()
            logger.info("Reinstated agent %s", agent_id)
            return res.json()
