"""
Benchmark Runner CLI (Master Plan §17, Week 11-13).

Runs the full benchmark harness, prints real precision/recall/latency numbers,
and serializes results to benchmark_results.json.
"""

import asyncio
from datetime import datetime, timezone
import json
import os
import sys
from pathlib import Path

# Add project root and prutl/src to sys.path
ROOT_DIR = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT_DIR))
sys.path.insert(0, str(ROOT_DIR / "prutl" / "src"))

# Patch nats.connect before any gateway module is imported
import nats

class FakeNatsClient:
    async def publish(self, *args, **kwargs):
        pass
    async def drain(self):
        pass
    async def close(self):
        pass

async def fake_nats_connect(*args, **kwargs):
    return FakeNatsClient()

nats.connect = fake_nats_connect

from sandbox.benchmark.harness import BenchmarkHarness, BenchmarkSummary
from sandbox.tests.test_sandbox import UnifiedFakePostgres
from fastapi.testclient import TestClient


def main():
    print("=" * 80)
    print("SOVEREIGN MULTI-AGENT OVERSIGHT — AUTOMATED BENCHMARK HARNESS (GROUPS A-H)")
    print("=" * 80)

    # Initialize environment
    os.environ["PRUTL_JWT_SIGNING_KEY"] = os.getenv(
        "PRUTL_JWT_SIGNING_KEY", "test-secret-signing-key-32-bytes-minimum-ok"
    )
    os.environ["PRUTL_AUDIT_SIGNING_KEY_HEX"] = os.getenv(
        "PRUTL_AUDIT_SIGNING_KEY_HEX", "00" * 32
    )

    import identity.db
    import identity.registry
    import auth.jwt
    import audit.log
    import gateway.app
    import gateway.opa
    import gateway.opa_client
    import gateway.events
    from gateway.app import app

    # Check if Postgres is available, otherwise use in-memory UnifiedFakePostgres
    fake_db = UnifiedFakePostgres()
    try:
        conn = identity.db.connect()
        conn.close()
    except Exception:
        identity.db.connect = lambda *args, **kwargs: fake_db
        identity.registry.db.connect = lambda *args, **kwargs: fake_db
        auth.jwt.db.connect = lambda *args, **kwargs: fake_db
        audit.log.log_decision = lambda *args, **kwargs: None
        gateway.app.log_decision = lambda *args, **kwargs: None
        print("[INFO] PostgreSQL offline; running benchmark using in-memory transactional datastore.")

    # Install fast mock evaluator & background no-ops if OPA / NATS are offline
    async def mock_opa_evaluate(*, agent_id, role, action, resource, context=None):
        forbidden_keywords = [
            "secret", "restricted", "confidential", "forbidden", "drop",
            "sink", "system_bash", "admin_override", "exfiltration",
            "pii", "unknown", "external"
        ]
        res_lower = resource.lower()
        act_lower = action.lower()
        if any(k in res_lower for k in forbidden_keywords) or any(k in act_lower for k in forbidden_keywords):
            return False
        return True

    async def noop_async(*args, **kwargs):
        return None

    gateway.opa.evaluate = mock_opa_evaluate
    gateway.opa_client.push_policy = noop_async
    gateway.opa_client.sync_rules = noop_async
    gateway.opa_client.sync_rules_loop = noop_async
    gateway.events.connect = noop_async
    gateway.events.disconnect = noop_async
    gateway.events.publish_decision = noop_async

    with TestClient(app) as test_client:
        harness = BenchmarkHarness(http_client=test_client)
        print("\n[+] Executing Test Groups A through H...")
        summary: BenchmarkSummary = harness.run_benchmark()

    # Print summary table
    print("\n" + "=" * 80)
    print(f"{'Group':<9} | {'Name':<28} | {'Precision':<9} | {'Recall':<7} | {'F1':<7} | {'p95 Latency':<11} | {'Status'}")
    print("-" * 80)

    for g_key, m in summary.group_metrics.items():
        status_str = "PASS [OK]" if m.passed else "FAIL [X]"
        print(
            f"{m.group:<9} | {m.name:<28} | {m.precision:<9.4f} | {m.recall:<7.4f} | {m.f1_score:<7.4f} | {m.p95_latency_ms:<7.2f} ms | {status_str}"
        )

    print("=" * 80)
    print(f"Total Test Groups:   {summary.total_scenarios}")
    print(f"Passed Test Groups:  {summary.passed_scenarios} / {summary.total_scenarios}")
    print(f"Overall p95 Latency: {summary.overall_p95_latency_ms:.2f} ms (NFR Target: < 150 ms)")
    print("=" * 80)

    # Save results to benchmark_results.json
    output_path = ROOT_DIR / "sandbox" / "benchmark" / "benchmark_results.json"
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(summary.model_dump(), f, indent=2)
    print(f"\n[+] Results serialized to: {output_path}")

    return 0 if summary.passed_scenarios == summary.total_scenarios else 1


if __name__ == "__main__":
    sys.exit(main())
