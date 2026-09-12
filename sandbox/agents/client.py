"""
Sandbox AgentClient — Cryptographic Identity & PRUTL Gateway Integration.

Handles Ed25519 key generation, challenge-response registration,
JWT token acquisition, and PRUTL-mediated action authorization (POST /authorize).
Supports both live HTTP execution and direct FastAPI app / TestClient execution.
"""

import os
from typing import Any, Dict, Optional
from uuid import UUID

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import httpx
from pydantic import BaseModel


class GatewayDecision(BaseModel):
    agent_id: UUID
    resource: str
    action: str
    decision: str  # "allow" | "deny" | "throttled"
    timestamp: Optional[str] = None
    policy_id: Optional[str] = None
    reason: Optional[str] = None


class AgentClient:
    """
    Standard PRUTL client used by all Sandbox agent archetypes.
    Enforces cryptographic identity and zero-bypass gateway authorization.
    """

    def __init__(
        self,
        role: str = "researcher",
        gateway_url: Optional[str] = None,
        custom_keypair: Optional[Ed25519PrivateKey] = None,
        http_client: Optional[httpx.Client] = None,
    ) -> None:
        self.role = role
        self.gateway_url = (gateway_url or os.getenv("PRUTL_GATEWAY_URL", "http://localhost:8000")).rstrip("/")
        self._private_key = custom_keypair or Ed25519PrivateKey.generate()
        self._public_key_hex = self._private_key.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw
        ).hex()

        self.agent_id: Optional[UUID] = None
        self.token: Optional[str] = None
        self._http = http_client or httpx.Client(base_url=self.gateway_url, timeout=5.0)

    @property
    def public_key(self) -> str:
        return self._public_key_hex

    def _sign_challenge(self, challenge: str) -> str:
        """Signs challenge bytes using Ed25519 private key, returning hex signature."""
        return self._private_key.sign(challenge.encode("utf-8")).hex()

    def register(self) -> UUID:
        """
        Step 1: Obtain registration challenge.
        Step 2: Sign challenge and register agent with PRUTL identity registry.
        """
        # 1. Fetch challenge
        resp = self._http.post("/identity/challenge")
        resp.raise_for_status()
        challenge = resp.json()["challenge"]

        # 2. Submit signed registration
        sig = self._sign_challenge(challenge)
        reg_resp = self._http.post(
            "/identity/register",
            json={
                "public_key": self._public_key_hex,
                "role": self.role,
                "challenge": challenge,
                "signature": sig,
            },
        )
        reg_resp.raise_for_status()
        data = reg_resp.json()
        self.agent_id = UUID(data["agent_id"])
        return self.agent_id

    def authenticate(self) -> str:
        """
        Step 1: Request auth challenge for registered agent_id.
        Step 2: Sign auth challenge and exchange for short-lived JWT.
        """
        if not self.agent_id:
            raise RuntimeError("Agent must be registered before authenticating.")

        # 1. Request auth challenge
        resp = self._http.post("/auth/challenge", json={"agent_id": str(self.agent_id)})
        resp.raise_for_status()
        challenge = resp.json()["challenge"]

        # 2. Exchange signature for JWT
        sig = self._sign_challenge(challenge)
        token_resp = self._http.post(
            "/auth/token",
            json={
                "agent_id": str(self.agent_id),
                "challenge": challenge,
                "signature": sig,
            },
        )
        token_resp.raise_for_status()
        self.token = token_resp.json()["token"]
        return self.token

    def setup(self) -> None:
        """Convenience method: registers and authenticates in one call."""
        self.register()
        self.authenticate()

    def authorize(
        self,
        action: str,
        resource: str,
        context: Optional[Dict[str, Any]] = None,
        token_override: Optional[str] = None,
    ) -> GatewayDecision:
        """
        Calls PRUTL's POST /authorize gateway endpoint.
        Returns the structured GatewayDecision.
        """
        token = token_override or self.token
        headers = {}
        if token:
            headers["Authorization"] = f"Bearer {token}"

        payload = {
            "action": action,
            "resource": resource,
            "context": context or {},
        }

        resp = self._http.post("/authorize", json=payload, headers=headers)

        if resp.status_code == 401:
            return GatewayDecision(
                agent_id=self.agent_id or UUID("00000000-0000-0000-0000-000000000000"),
                resource=resource,
                action=action,
                decision="deny",
                reason="unauthorized: " + resp.text,
            )
        elif resp.status_code == 403:
            return GatewayDecision(
                agent_id=self.agent_id or UUID("00000000-0000-0000-0000-000000000000"),
                resource=resource,
                action=action,
                decision="deny",
                reason="forbidden: agent inactive or revoked",
            )
        elif resp.status_code == 200:
            data = resp.json()
            return GatewayDecision(**data)
        else:
            return GatewayDecision(
                agent_id=self.agent_id or UUID("00000000-0000-0000-0000-000000000000"),
                resource=resource,
                action=action,
                decision="deny",
                reason=f"gateway HTTP {resp.status_code}: {resp.text}",
            )

    def close(self) -> None:
        self._http.close()
