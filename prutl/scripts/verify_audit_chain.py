#!/usr/bin/env python3
"""
Standalone audit-chain verification script (FR-11).

Reads every row from audit_logs via a read-only Postgres connection, recomputes
the full hash chain from genesis, and verifies every Ed25519 signature.

Exit codes:
  0  — chain valid (or empty).
  1  — chain broken; the first broken log_id is printed.
  2  — configuration / connection error.

Usage (PowerShell):
  $env:POSTGRES_HOST = "127.0.0.1"
  $env:PRUTL_AUDIT_SIGNING_KEY_HEX = "<64-hex>"   # or PRUTL_AUDIT_PUBLIC_KEY_HEX
  python prutl/scripts/verify_audit_chain.py
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from identity import db


def main() -> int:
    print("PRUTL audit chain verification")
    print("DB target:", db.get_dsn().split("//", 1)[1].split("@")[-1])

    try:
        conn = db.bootstrap_connect()
    except Exception as exc:  # noqa: BLE001
        print(f"[ERROR] could not connect: {exc!r}")
        return 2

    try:
        from audit.verify import verify_chain

        ok, broken_id, message = verify_chain(conn)
    except Exception as exc:  # noqa: BLE001
        print(f"[ERROR] verification raised: {exc!r}")
        return 2
    finally:
        conn.close()

    if ok:
        print(f"[PASS] {message}")
        return 0

    print(f"[FAIL] first broken row: log_id={broken_id}")
    print(f"       {message}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
