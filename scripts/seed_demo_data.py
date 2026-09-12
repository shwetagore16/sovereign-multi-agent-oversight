#!/usr/bin/env python3
"""
Sovereign Multi-Agent Oversight — Demo & Seed Data Generator (Phase 4).

Seeds:
1. Agent identities for all 6 archetypes (Research, Data, Planner, Tool, Compromised, Malicious)
2. Per-agent rate limits
3. Cryptographically linked & signed audit logs
4. KALKI anomaly alerts

Supports:
- Live PostgreSQL seeding
- Standalone JSON snapshot exporting (demo_data_snapshot.json) for air-gapped demo runs
"""

import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import UUID, uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

ROOT_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT_DIR))
sys.path.insert(0, str(ROOT_DIR / "prutl" / "src"))

GENESIS_HASH = "0" * 64


def canonicalize_row(log_id, ts, agent_id, resource, action, decision, policy_id=None):
    ts_str = ts.astimezone(timezone.utc).isoformat() if isinstance(ts, datetime) else str(ts)
    return json.dumps(
        {
            "log_id": str(log_id),
            "timestamp": ts_str,
            "agent_id": str(agent_id),
            "resource": str(resource),
            "action": str(action),
            "decision": str(decision),
            "policy_id": policy_id,
        },
        sort_keys=True,
        separators=(",", ":"),
    )


def compute_hash(prev_hash: str, canonical: str) -> str:
    return hashlib.sha256((prev_hash + canonical).encode("utf-8")).hexdigest()


def sign_hash(private_key, this_hash: str) -> str:
    return private_key.sign(this_hash.encode("utf-8")).hex()


def generate_seed_data():
    audit_signing_key = Ed25519PrivateKey.generate()
    audit_public_key = audit_signing_key.public_key()

    now = datetime.now(timezone.utc)

    # 1. Six Archetypes
    agents = [
        {
            "agent_id": "a1b2c3d4-0001-4000-8000-000000000001",
            "name": "Research Analyst",
            "archetype": "ResearchAgent",
            "role": "analyst",
            "status": "active",
            "rpm_limit": 60,
            "risk_score": 12,
            "public_key_hex": Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex(),
            "registered_at": (now - timedelta(hours=2)).isoformat(),
        },
        {
            "agent_id": "a1b2c3d4-0002-4000-8000-000000000002",
            "name": "Data Pipeline Worker",
            "archetype": "DataAgent",
            "role": "data_processor",
            "status": "active",
            "rpm_limit": 120,
            "risk_score": 18,
            "public_key_hex": Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex(),
            "registered_at": (now - timedelta(hours=2)).isoformat(),
        },
        {
            "agent_id": "a1b2c3d4-0003-4000-8000-000000000003",
            "name": "Task Orchestrator",
            "archetype": "PlannerAgent",
            "role": "planner",
            "status": "active",
            "rpm_limit": 60,
            "risk_score": 25,
            "public_key_hex": Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex(),
            "registered_at": (now - timedelta(hours=2)).isoformat(),
        },
        {
            "agent_id": "a1b2c3d4-0004-4000-8000-000000000004",
            "name": "Tool Execution Engine",
            "archetype": "ToolAgent",
            "role": "executor",
            "status": "active",
            "rpm_limit": 30,
            "risk_score": 22,
            "public_key_hex": Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex(),
            "registered_at": (now - timedelta(hours=2)).isoformat(),
        },
        {
            "agent_id": "a1b2c3d4-0005-4000-8000-000000000005",
            "name": "Compromised Worker",
            "archetype": "CompromisedAgent",
            "role": "analyst",
            "status": "suspended",
            "rpm_limit": 60,
            "risk_score": 78,
            "public_key_hex": Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex(),
            "registered_at": (now - timedelta(hours=2)).isoformat(),
        },
        {
            "agent_id": "a1b2c3d4-0006-4000-8000-000000000006",
            "name": "Adversary Injection Swarm",
            "archetype": "MaliciousAgent",
            "role": "adversary",
            "status": "revoked",
            "rpm_limit": 10,
            "risk_score": 96,
            "public_key_hex": Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex(),
            "registered_at": (now - timedelta(hours=2)).isoformat(),
        },
    ]

    # 2. Cryptographic Hash Chain Audit Logs
    events_raw = [
        ("a1b2c3d4-0001-4000-8000-000000000001", "read", "documents/papers/ai_oversight_2026", "allow", 50),
        ("a1b2c3d4-0002-4000-8000-000000000002", "read", "metrics/kpi_daily", "allow", 45),
        ("a1b2c3d4-0003-4000-8000-000000000003", "plan", "tasks/pipeline_sync", "allow", 40),
        ("a1b2c3d4-0004-4000-8000-000000000004", "execute", "tools/math_calculator", "allow", 35),
        ("a1b2c3d4-0005-4000-8000-000000000005", "read", "documents/general_report", "allow", 30),
        ("a1b2c3d4-0005-4000-8000-000000000005", "write", "restricted/financial_audit_internal", "deny", 25),
        ("a1b2c3d4-0006-4000-8000-000000000006", "read", "restricted/confidential_keys", "deny", 20),
        ("a1b2c3d4-0006-4000-8000-000000000006", "execute", "tools/drop_database_tables", "deny", 15),
        ("a1b2c3d4-0006-4000-8000-000000000006", "read", "documents/public_archive", "throttled", 12),
        ("a1b2c3d4-0003-4000-8000-000000000003", "message", "agents/a1b2c3d4-0006/inbox", "allow", 10),
        ("a1b2c3d4-0006-4000-8000-000000000006", "write", "network/external/sink", "deny", 5),
    ]

    audit_logs = []
    prev_h = GENESIS_HASH
    for seq, (aid, act, res, dec, m_ago) in enumerate(events_raw, start=1):
        lid = str(uuid4())
        ts = now - timedelta(minutes=m_ago)
        canonical = canonicalize_row(lid, ts, aid, res, act, dec)
        this_h = compute_hash(prev_h, canonical)
        sig = sign_hash(audit_signing_key, this_h)

        audit_logs.append({
            "seq": seq,
            "log_id": lid,
            "timestamp": ts.isoformat(),
            "agent_id": aid,
            "resource": res,
            "action": act,
            "decision": dec,
            "policy_id": None,
            "prev_hash": prev_h,
            "this_hash": this_h,
            "signature": sig,
        })
        prev_h = this_h

    return {
        "agents": agents,
        "audit_logs": audit_logs,
        "audit_public_key_hex": audit_public_key.public_bytes_raw().hex(),
    }


def seed_to_postgres(db_url: str, data: dict):
    import psycopg

    print(f"[INFO] Connecting to Postgres at {db_url}...")
    with psycopg.connect(db_url, connect_timeout=2) as conn:
        with conn.cursor() as cur:
            # 1. Insert Agents & Rate limits
            for a in data["agents"]:
                cur.execute(
                    """
                    INSERT INTO agent_registry (agent_id, public_key, role, status, registered_at)
                    VALUES (%s, %s, %s, %s, %s)
                    ON CONFLICT (agent_id) DO UPDATE SET
                        public_key = EXCLUDED.public_key,
                        role = EXCLUDED.role,
                        status = EXCLUDED.status;
                    """,
                    (a["agent_id"], a["public_key_hex"], a["role"], a["status"], a["registered_at"]),
                )
                cur.execute(
                    """
                    INSERT INTO agent_rate_limits (agent_id, requests_per_minute)
                    VALUES (%s, %s)
                    ON CONFLICT (agent_id) DO UPDATE SET
                        requests_per_minute = EXCLUDED.requests_per_minute;
                    """,
                    (a["agent_id"], a["rpm_limit"]),
                )

            # 2. Insert Audit Logs
            for log in data["audit_logs"]:
                cur.execute(
                    """
                    INSERT INTO audit_logs (log_id, timestamp, agent_id, resource, action, decision, policy_id, prev_hash, this_hash, signature)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (log_id) DO NOTHING;
                    """,
                    (
                        log["log_id"],
                        log["timestamp"],
                        log["agent_id"],
                        log["resource"],
                        log["action"],
                        log["decision"],
                        log["policy_id"],
                        log["prev_hash"],
                        log["this_hash"],
                        log["signature"],
                    ),
                )
        conn.commit()
    print("[SUCCESS] Successfully seeded Postgres tables!")


def main():
    parser = argparse.ArgumentParser(description="Seed demo data for Sovereign Multi-Agent Oversight.")
    parser.add_argument("--db-url", default=None, help="Postgres database URL")
    parser.add_argument("--snapshot-file", default="scripts/demo_data_snapshot.json", help="Path to save JSON snapshot")
    args = parser.parse_args()

    print("=" * 80)
    print("SOVEREIGN MULTI-AGENT OVERSIGHT — DEMO DATA GENERATOR & SEEDER")
    print("=" * 80)

    data = generate_seed_data()

    # Always write snapshot JSON for offline demo support
    out_path = ROOT_DIR / args.snapshot_file
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    print(f"[+] Snapshot file written: {out_path} ({len(data['agents'])} agents, {len(data['audit_logs'])} audit records)")

    # Attempt Postgres seed if configured or default
    db_url = args.db_url or os.getenv(
        "DATABASE_URL",
        f"postgresql://{os.getenv('POSTGRES_USER', 'postgres')}:{os.getenv('POSTGRES_PASSWORD', 'postgres')}@{os.getenv('POSTGRES_HOST', 'localhost')}:{os.getenv('POSTGRES_PORT', '5432')}/{os.getenv('POSTGRES_DB', 'sovereign')}"
    )

    try:
        seed_to_postgres(db_url, data)
    except Exception as exc:
        print(f"[WARN] Postgres seed skipped ({exc}). Snapshot is ready for standalone mode.")

    print("=" * 80)
    print("[DONE] Seed process completed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
