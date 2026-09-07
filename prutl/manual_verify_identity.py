"""
Manual, one-shot verification of the PRUTL identity module against a REAL
running Postgres. NOT part of the pytest suite and NOT run by CI — a human
runs this once to confirm the registration / replay-protection flow against
the actual database.

Usage:
  docker compose up -d postgres          # or point at any reachable Postgres
  # from your host machine the container hostname usually won't resolve,
  # so point at localhost first, in PowerShell:
  $env:POSTGRES_HOST = "localhost"
  python prutl/manual_verify_identity.py

This script only reads/writes rows; it never deletes them, so the test agent
row is left in agent_registry for manual inspection after the run.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "src"))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from identity import db
from identity.models import RegisterRequest
from identity.registry import (
    ChallengeAlreadyUsedError,
    generate_challenge,
    lookup,
    register,
    revoke,
)

ROLE = "manual-verify"


def _sign(private_key, challenge: str) -> str:
    return private_key.sign(challenge.encode("utf-8")).hex()


def _check(name: str, fn, expected_error=None) -> bool:
    """
    Runs one manual step. Returns True if it behaved as expected. If
    expected_error is given, that exact error type must be raised.
    """
    try:
        fn()
    except Exception as exc:  # noqa: BLE001 - diagnostic script: report any failure
        if expected_error is not None and isinstance(exc, expected_error):
            print(f"[PASS] {name} (correctly rejected: {type(exc).__name__})")
            return True
        print(f"[FAIL] {name}: {type(exc).__name__}: {exc}")
        return False
    if expected_error is not None:
        print(f"[FAIL] {name}: no rejection raised, expected {expected_error.__name__}")
        return False
    print(f"[PASS] {name}")
    return True


def main() -> int:
    checks = 6
    passed = 0
    ctx = {}

    print("PRUTL identity — manual end-to-end verification (real Postgres)")
    print("Target:", db.get_dsn().split("//", 1)[1].split("@")[-1])

    try:
        db.init_schema()
        conn = db.connect()
        try:
            rows = conn.execute(
                "SELECT tablename FROM pg_tables WHERE schemaname = 'public' "
                "AND tablename IN ('agent_registry', 'pending_challenges')"
            ).fetchall()
        finally:
            conn.close()
        tables = {r[0] for r in rows}
        assert {"agent_registry", "pending_challenges"} <= tables, tables
        print("[PASS] 1. init_schema() applied schema.sql (both tables exist)")

        keypair = Ed25519PrivateKey.generate()
        ctx["public_key"] = (
            keypair.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        )
        ctx["keypair"] = keypair
        print("[PASS] 2. generated a fresh Ed25519 keypair (private key stays local)")
        passed += 2
    except Exception as exc:  # noqa: BLE001 - diagnostic script: report any failure
        print(f"[FAIL] 1/2. setup failed: {exc!r}")
        print("[SKIP] remaining checks need a reachable Postgres and a keypair")
        print(f"[SUMMARY] {passed}/{checks} checks passed")
        return 1

    def step3():
        challenge = generate_challenge()
        request = RegisterRequest(
            public_key=ctx["public_key"],
            role=ROLE,
            challenge=challenge,
            signature=_sign(ctx["keypair"], challenge),
        )
        record = register(request)
        ctx["request"] = request
        ctx["agent_id"] = record.agent_id
        print(f"       agent_id={record.agent_id} status={record.status.value}")

    def step4():
        got = lookup(ctx["agent_id"])
        assert got.agent_id == ctx["agent_id"]
        assert got.status.value == "active"
        assert got.public_key == ctx["public_key"]
        print(f"       status={got.status.value} role={got.role}, matches registered agent")

    def step5():
        revoked = revoke(ctx["agent_id"])
        assert revoked.status.value == "revoked"
        assert revoked.revoked_at is not None
        again = lookup(ctx["agent_id"])
        assert again.status.value == "revoked"
        assert again.revoked_at is not None
        print(f"       status={again.status.value} revoked_at={again.revoked_at}")

    passed += _check("3. register() with a real challenge signature", step3)
    passed += _check("4. lookup() returns the registered agent", step4)
    passed += _check("5. revoke() then lookup() shows status=revoked", step5)
    passed += _check(
        "6. replay registration with the same (challenge, signature)",
        lambda: register(ctx["request"]),
        expected_error=ChallengeAlreadyUsedError,
    )

    print(f"[SUMMARY] {passed}/{checks} checks passed")
    if "agent_id" in ctx:
        print(
            f"[NOTE] agent row left in agent_registry (agent_id={ctx['agent_id']}); "
            "delete manually if desired"
        )
    return 0 if passed == checks else 1


if __name__ == "__main__":
    sys.exit(main())