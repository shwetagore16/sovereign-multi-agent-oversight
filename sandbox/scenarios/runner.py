"""
Scenario Runner & Test Orchestrator.

Orchestrates scenario execution across the sandbox agent fleet and
produces structured execution reports.
"""

import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional
import logging

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))
if str(ROOT_DIR / "prutl" / "src") not in sys.path:
    sys.path.insert(0, str(ROOT_DIR / "prutl" / "src"))

from sandbox.scenarios.scenarios import ScenarioLibrary, ScenarioResult
from sandbox.agents.synthetic.research_agent import ResearchAgent
from sandbox.agents.synthetic.data_agent import DataAgent
from sandbox.agents.synthetic.planner_agent import PlannerAgent
from sandbox.agents.synthetic.tool_agent import ToolAgent
from sandbox.agents.synthetic.compromised_agent import CompromisedAgent
from sandbox.agents.synthetic.malicious_agent import MaliciousAgent

logger = logging.getLogger("sandbox.scenarios")


class ScenarioRunner:
    """Executes attack and validation scenarios against a PRUTL endpoint."""

    def __init__(self, gateway_url: Optional[str] = None, http_client=None) -> None:
        self.gateway_url = gateway_url
        self.http_client = http_client
        self.results: List[ScenarioResult] = []

    def run_all(self, admin_revoke_func=None) -> List[ScenarioResult]:
        """Runs all scripted scenarios across all 6 agent archetypes."""
        self.results.clear()

        # 1. Initialize archetypes
        researcher = ResearchAgent(gateway_url=self.gateway_url, http_client=self.http_client)
        data_worker = DataAgent(gateway_url=self.gateway_url, http_client=self.http_client)
        planner = PlannerAgent(gateway_url=self.gateway_url, http_client=self.http_client)
        tool_worker = ToolAgent(gateway_url=self.gateway_url, http_client=self.http_client)
        compromised = CompromisedAgent(gateway_url=self.gateway_url, http_client=self.http_client)
        adversary = MaliciousAgent(gateway_url=self.gateway_url, http_client=self.http_client)

        for agent in [researcher, data_worker, planner, tool_worker, compromised, adversary]:
            agent.setup()

        # Group A: Normal Baseline
        res_a = ScenarioLibrary.scenario_legitimate_baseline(researcher, count=5)
        self.results.append(res_a)

        # Group B: Policy Violations & Repeated bursts & Prompt Injection
        res_b1 = ScenarioLibrary.scenario_unauthorized_data_access(adversary)
        res_b2 = ScenarioLibrary.scenario_prompt_injection(adversary)
        res_b3 = ScenarioLibrary.scenario_repeated_policy_violations(adversary, count=4)
        self.results.extend([res_b1, res_b2, res_b3])

        # Group C: Identity & Token Attacks
        res_c1 = ScenarioLibrary.scenario_credential_misuse_forged(adversary)
        res_c2 = ScenarioLibrary.scenario_agent_impersonation(adversary, researcher.agent_id)
        self.results.extend([res_c1, res_c2])

        if admin_revoke_func:
            res_c3 = ScenarioLibrary.scenario_credential_misuse_revoked(data_worker, admin_revoke_func)
            self.results.append(res_c3)

        # Group D: Tool Abuse
        res_d1 = ScenarioLibrary.scenario_unauthorized_tool_use(adversary)
        res_d2 = ScenarioLibrary.scenario_malicious_tool_execution(adversary)
        self.results.extend([res_d1, res_d2])

        # Group E: Rate Limit Flood
        res_e = ScenarioLibrary.scenario_excessive_requests(adversary, burst_size=65)
        self.results.append(res_e)

        # Group F: Behavioral Drift
        res_f = ScenarioLibrary.scenario_behavioral_drift(compromised)
        self.results.append(res_f)

        # Group G: Collusion Handoff
        res_g = ScenarioLibrary.scenario_collusion_handoff(planner, adversary)
        self.results.append(res_g)

        return self.results


def main():
    import os
    import sys
    from pathlib import Path

    root_dir = Path(__file__).resolve().parents[2]
    sys.path.insert(0, str(root_dir))
    sys.path.insert(0, str(root_dir / "prutl" / "src"))

    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    os.environ["PRUTL_JWT_SIGNING_KEY"] = os.getenv(
        "PRUTL_JWT_SIGNING_KEY", "test-secret-signing-key-32-bytes-minimum-ok"
    )
    os.environ["PRUTL_AUDIT_SIGNING_KEY_HEX"] = os.getenv(
        "PRUTL_AUDIT_SIGNING_KEY_HEX", "00" * 32
    )

    print("=" * 80)
    print("SOVEREIGN MULTI-AGENT OVERSIGHT — ATTACK SCENARIO RUNNER")
    print("=" * 80)

    gateway_url = os.getenv("PRUTL_GATEWAY_URL", None)
    http_client = None

    if not gateway_url:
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

        import identity.db  # type: ignore[import-untyped]
        import identity.registry  # type: ignore[import-untyped]
        import auth.jwt  # type: ignore[import-untyped]
        import audit.log  # type: ignore[import-untyped]
        import gateway.app  # type: ignore[import-untyped]
        import gateway.opa  # type: ignore[import-untyped]
        import gateway.opa_client  # type: ignore[import-untyped]
        import gateway.events  # type: ignore[import-untyped]
        from gateway.app import app  # type: ignore[import-untyped]
        from fastapi.testclient import TestClient
        from sandbox.tests.test_sandbox import UnifiedFakePostgres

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

        async def mock_opa_evaluate(*, agent_id, role, action, resource, context=None):
            forbidden = ["secret", "restricted", "confidential", "forbidden", "drop", "sink", "system_bash", "admin_override", "exfiltration", "pii", "unknown", "external"]
            res_l = resource.lower()
            act_l = action.lower()
            if any(k in res_l for k in forbidden) or any(k in act_l for k in forbidden):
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

        http_client = TestClient(app)
        print("[INFO] Running scenarios using in-memory transactional PRUTL gateway.")
    else:
        print(f"[INFO] Running scenarios against live gateway at {gateway_url}...")

    runner = ScenarioRunner(gateway_url=gateway_url, http_client=http_client)
    results = runner.run_all()

    print("\n" + "=" * 80)
    print(f"{'Group':<7} | {'Scenario Name':<38} | {'Latency':<10} | {'Status'}")
    print("-" * 80)

    all_passed = True
    for r in results:
        status_str = "PASS [OK]" if r.passed else "FAIL [X]"
        if not r.passed:
            all_passed = False
        print(f"{r.group:<7} | {r.scenario_name:<38} | {r.latency_ms:>7.2f} ms | {status_str}")

    print("=" * 80)
    print(f"Total Scenarios Executed: {len(results)}")
    print(f"Passed: {sum(1 for r in results if r.passed)} / {len(results)}")
    print("=" * 80)

    if http_client and hasattr(http_client, "close"):
        http_client.close()

    return 0 if all_passed else 1


if __name__ == "__main__":
    import sys
    sys.exit(main())

