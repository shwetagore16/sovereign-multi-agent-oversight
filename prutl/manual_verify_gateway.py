"""
Manual, one-shot verification of the PRUTL gateway against REAL Postgres and a
REAL OPA container on localhost. NOT part of the pytest suite and NOT run by
CI — a human runs this once to confirm the full flow end-to-end:

  register agent -> request auth challenge -> issue JWT -> POST /authorize
  -> the gateway asks the real OPA REST API and returns a decision.

Running the TestClient as a context manager drives the real FastAPI lifespan,
so the gateway pushes policy.rego to OPA at startup (push_policy retries with
backoff against localhost:8181) and attempts a rule sync. With no ACTIVE rules
synced, the prutl policy's `default allow := true` applies, so the probe
request is expected to be ALLOWED.

Usage (PowerShell):
  docker compose up -d postgres opa
  $env:PRUTL_JWT_SIGNING_KEY = "a-real-32+byte-secret-not-used-anywhere-else"
  $env:PRUTL_APP_USER = "prutl_app"; $env:PRUTL_APP_PASSWORD = "..."
  $env:PRUTL_AUDIT_SIGNING_KEY_HEX = "<64-hex-chars>"
  python prutl/manual_verify_gateway.py

Leaves one test agent row in agent_registry (delete manually if desired).
"""

import os
import sys
from uuid import UUID

os.environ["POSTGRES_HOST"] = "127.0.0.1"
os.environ.setdefault("PRUTL_OPA_URL", "http://127.0.0.1:8181")

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "src"))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient

from auth.jwt import TokenRequest, issue_token, request_auth_challenge
from identity import db
from identity.models import RegisterRequest
from identity.registry import generate_challenge, register

ROLE = "manual-verify-gateway"


def _sign(private_key, challenge: str) -> str:
    return private_key.sign(challenge.encode("utf-8")).hex()


def main() -> int:
    print("PRUTL gateway — manual end-to-end verification (real Postgres + real OPA)")
    print("DB target:", db.get_dsn().split("//", 1)[1].split("@")[-1])

    signing_key = os.getenv("PRUTL_JWT_SIGNING_KEY", "")
    if len(signing_key.encode("utf-8")) < 32:
        print(
            "Set PRUTL_JWT_SIGNING_KEY to a >=32-byte value first "
            "(e.g. `$env:PRUTL_JWT_SIGNING_KEY = '...'`), then rerun."
        )
        return 1
    opa_url = os.getenv("PRUTL_OPA_URL", "")
    print("OPA base URL:", opa_url)

    # The audit chain needs an Ed25519 signing key; for a one-shot diagnostic
    # run, generate a fresh throwaway key so the tool works out of the box.
    if not os.getenv("PRUTL_AUDIT_SIGNING_KEY_HEX"):
        import secrets

        os.environ["PRUTL_AUDIT_SIGNING_KEY_HEX"] = secrets.token_hex(32)
        print("[WARN] PRUTL_AUDIT_SIGNING_KEY_HEX not set; using a fresh throwaway key")

    try:
        db.init_schema()
        conn = db.connect()
        try:
            rows = conn.execute(
                "SELECT tablename FROM pg_tables WHERE schemaname = 'public' "
                "AND tablename IN ('agent_registry', 'pending_challenges', 'auth_challenges')"
            ).fetchall()
        finally:
            conn.close()
        tables = {r[0] for r in rows}
        assert {"agent_registry", "pending_challenges", "auth_challenges"} <= tables, tables
        print("[PASS] 1. init_schema() applied schema.sql (all three tables exist)")
    except Exception as exc:  # noqa: BLE001 - diagnostic script: report any failure
        print(f"[FAIL] 1. setup failed: {exc!r}")
        print("[SUMMARY] aborting")
        return 1

    try:
        keypair = Ed25519PrivateKey.generate()
        public_key = keypair.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        print("[PASS] 2. generated a fresh Ed25519 keypair")

        challenge = generate_challenge()
        record = register(
            RegisterRequest(
                public_key=public_key,
                role=ROLE,
                challenge=challenge,
                signature=_sign(keypair, challenge),
            )
        )
        agent_id = record.agent_id
        print(f"       registered agent_id={agent_id} status={record.status.value}")

        auth_challenge = request_auth_challenge(agent_id)
        token = issue_token(
            TokenRequest(
                agent_id=agent_id,
                challenge=auth_challenge.challenge,
                signature=_sign(keypair, auth_challenge.challenge),
            )
        )
        print(f"[PASS] 3. issued a JWT (expires {token.expires_at}) via auth module")
    except Exception as exc:  # noqa: BLE001 - diagnostic script: report any failure
        print(f"[FAIL] 2-3. register/challenge/issue failed: {exc!r}")
        print("[SUMMARY] aborting")
        return 1

    try:
        from gateway.app import app

        with TestClient(app) as client:
            response = client.post(
                "/authorize",
                json={"action": "READ", "resource": "test-data"},
                headers={"Authorization": f"Bearer {token.token}"},
            )
        print(f"[PASS] 4. POST /authorize returned status {response.status_code}")
        body = response.json()
        print(f"       decision={body.get('decision')} agent_id={body.get('agent_id')}")
    except Exception as exc:  # noqa: BLE001 - diagnostic script: report any failure
        print(f"[FAIL] 4. gateway call failed: {exc!r}")
        print("[SUMMARY] aborting")
        return 1

    if response.status_code != 200:
        print(f"[FAIL] 5. expected HTTP 200, got {response.status_code}: {body}")
        print("[SUMMARY] gateway rejected the request")
        return 1
    print("[PASS] 5. gateway returned 200 OK")
    print(f"[SUMMARY] OPA URL: {opa_url} | status: {response.status_code} | "
          f"decision: {body.get('decision')}")

    try:
        UUID(str(body.get("agent_id")))
    except Exception as exc:  # noqa: BLE001 - diagnostic script: report any failure
        print(f"[WARN] agent_id in response is not a UUID: {exc!r}")

    try:
        from audit.verify import verify_chain

        conn = db.connect()
        try:
            ok, broken_id, message = verify_chain(conn)
        finally:
            conn.close()
        if ok:
            print(f"[PASS] 6. audit chain verifies: {message}")
        else:
            print(f"[FAIL] 6. audit chain broken at log_id={broken_id}: {message}")
            return 1
    except Exception as exc:  # noqa: BLE001 - diagnostic script: report any failure
        print(f"[FAIL] 6. audit chain verification failed: {exc!r}")
        return 1

    print(f"[SUMMARY] OPA URL: {opa_url} | status: {response.status_code} | "
          f"decision: {body.get('decision')} | audit chain: verified")
    return 0


if __name__ == "__main__":
    sys.exit(main())