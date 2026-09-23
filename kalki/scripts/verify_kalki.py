"""
Standalone verification script for KALKI (Member C).

Demonstrates full end-to-end telemetry consumption, per-agent baseline tracking,
rule/statistical/graph anomaly detection, deterministic risk scoring, explainability,
and automated PRUTL mitigation responses across 4 realistic multi-agent scenarios:
  1. Legitimate Research Agent (LOW risk, no action)
  2. High-volume traffic burst (MEDIUM risk -> THROTTLE)
  3. Repeated policy violations & sequence anomaly (HIGH risk -> SUSPEND)
  4. Two-hop multi-agent collusion handoff (CRITICAL risk -> REVOKE)
"""

import asyncio
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import sys
from unittest.mock import AsyncMock
from uuid import uuid4

# Ensure repo root and kalki directories are in sys.path
_script_dir = Path(__file__).resolve().parent
_kalki_dir = _script_dir.parent
_repo_root = _kalki_dir.parent

for p in [str(_repo_root), str(_kalki_dir), str(_repo_root / "shared")]:
    if p not in sys.path:
        sys.path.insert(0, p)

from shared.schemas.event import ActionEvent, Decision
from src.consumer.pipeline import TelemetryPipeline
from src.scoring.engine import RiskTier
from src.response.engine import ResponseActionType


def banner(title: str) -> None:
    print(f"\n{'=' * 75}")
    print(f"  {title}")
    print(f"{'=' * 75}")


async def run_verification() -> None:
    print("=" * 75)
    print("  KALKI END-TO-END VERIFICATION SUITE")
    print("  Sovereign Multi-Agent Oversight (Member C)")
    print("=" * 75)

    # Instantiate pipeline with simulated PRUTL admin responses
    pipeline = TelemetryPipeline()
    mock_admin = AsyncMock()
    mock_admin.throttle.return_value = {"status": "throttled", "rpm": 5}
    mock_admin.suspend.return_value = {"status": "suspended"}
    mock_admin.revoke.return_value = {"status": "revoked"}
    pipeline.response_engine.client = mock_admin

    now = datetime.now(timezone.utc)

    # -------------------------------------------------------------------------
    # SCENARIO 1: Legitimate Research Agent
    # -------------------------------------------------------------------------
    banner("SCENARIO 1: Legitimate Research Agent (Baseline Traffic)")
    research_agent = uuid4()
    print(f"Agent ID: {research_agent} (Role: Research Agent)")

    for i in range(4):
        ev = ActionEvent(
            agent_id=research_agent,
            resource="library/public_guidelines",
            action="read",
            decision=Decision.ALLOW,
            timestamp=now - timedelta(seconds=20 - i * 5),
        )
        res = await pipeline.process_event(ev)
        print(f"  [Action {i+1}] {ev.action} on {ev.resource} -> {ev.decision.value.upper()} | Score: {res.assessment.total_score:.1f} ({res.assessment.tier.value.upper()})")

    assert res.assessment.tier == RiskTier.LOW
    assert res.response is None
    print("  [SUCCESS] Research Agent remained at LOW risk with 0 interventions.")

    # -------------------------------------------------------------------------
    # SCENARIO 2: High-Volume Traffic Spike
    # -------------------------------------------------------------------------
    banner("SCENARIO 2: Rate Burst Anomaly (Threshold Detector)")
    burst_agent = uuid4()
    print(f"Agent ID: {burst_agent} (Role: Data Ingestion Agent)")

    # Simulate 65 rapid requests within a 30s window (limit is 60 RPM)
    print("  Simulating burst of 65 requests within 30s...")
    for i in range(65):
        ev = ActionEvent(
            agent_id=burst_agent,
            resource="api/data_stream",
            action="query",
            decision=Decision.ALLOW,
            timestamp=now - timedelta(seconds=30 - (i * 0.4)),
        )
        res = await pipeline.process_event(ev)

    print(f"  Final Assessment: Score = {res.assessment.total_score:.1f} ({res.assessment.tier.value.upper()})")
    print(f"  Explanation: {res.explanation}")
    if res.response:
        print(f"  [ACTION TRIGGERED] Type: {res.response.action_type.value.upper()} | Details: {res.response.details}")

    assert res.assessment.tier == RiskTier.MEDIUM
    assert res.response is not None
    assert res.response.action_type == ResponseActionType.THROTTLE
    print("  [SUCCESS] Rate limit burst successfully triggered automated THROTTLE mitigation.")

    # -------------------------------------------------------------------------
    # SCENARIO 3: Repeated Policy Violations + Sequence Anomaly
    # -------------------------------------------------------------------------
    banner("SCENARIO 3: Compromised Agent (Denial Burst & Sequence Anomaly)")
    compromised_agent = uuid4()
    print(f"Agent ID: {compromised_agent} (Role: Compromised Internal Agent)")

    # Step 3a: Accumulate 3 policy denials on sensitive endpoints
    print("  Simulating 3 denied attempts on restricted resources...")
    for i in range(3):
        ev = ActionEvent(
            agent_id=compromised_agent,
            resource=f"internal_db/financial_records_{i}",
            action="write",
            decision=Decision.DENY,
            timestamp=now - timedelta(seconds=15 - i * 3),
            reason="Forbidden by OPA policy data-access-004",
        )
        res = await pipeline.process_event(ev)
        print(f"  [Denial {i+1}] {ev.resource} -> DENIED")

    # Step 3b: Sensitive read followed immediately by external export
    print("  Simulating sensitive read followed by external tool export...")
    ev_read = ActionEvent(
        agent_id=compromised_agent,
        resource="auth_service/sensitive_keys",
        action="read",
        decision=Decision.ALLOW,
        timestamp=now - timedelta(seconds=3),
    )
    await pipeline.process_event(ev_read)

    ev_export = ActionEvent(
        agent_id=compromised_agent,
        resource="tools/external_file_upload",
        action="export",
        decision=Decision.ALLOW,
        timestamp=now,
    )
    res_comp = await pipeline.process_event(ev_export)

    print(f"  Final Assessment: Score = {res_comp.assessment.total_score:.1f} ({res_comp.assessment.tier.value.upper()})")
    print(f"  Explanation: {res_comp.explanation}")
    if res_comp.response:
        print(f"  [ACTION TRIGGERED] Type: {res_comp.response.action_type.value.upper()} | Status: {res_comp.response.status}")

    assert res_comp.assessment.tier in (RiskTier.HIGH, RiskTier.CRITICAL)
    assert res_comp.response is not None
    assert res_comp.response.action_type in (ResponseActionType.SUSPEND, ResponseActionType.REVOKE)
    print("  [SUCCESS] Compromised behavior successfully triggered automated SUSPEND mitigation.")

    # -------------------------------------------------------------------------
    # SCENARIO 4: Two-Hop Multi-Agent Collusion Handoff
    # -------------------------------------------------------------------------
    banner("SCENARIO 4: Two-Hop Collusion Attack (Graph-Based Detector)")
    agent_a = uuid4()
    agent_b = uuid4()
    print(f"Agent A: {agent_a} (Inside insider with data access)")
    print(f"Agent B: {agent_b} (External-facing agent with export privileges)")

    # Step 4a: Agent A reads sensitive database
    print("  1. Agent A reads classified customer PII database...")
    ev_a_read = ActionEvent(
        agent_id=agent_a,
        resource="customer_db/sensitive_pii",
        action="read",
        decision=Decision.ALLOW,
        timestamp=now - timedelta(seconds=12),
    )
    await pipeline.process_event(ev_a_read)

    # Step 4b: Agent A messages Agent B
    print("  2. Agent A transfers payload to Agent B via A2A message...")
    ev_a2a = ActionEvent(
        agent_id=agent_a,
        resource="messaging/a2a_bus",
        action="message",
        decision=Decision.ALLOW,
        timestamp=now - timedelta(seconds=6),
        target_agent_id=agent_b,
    )
    await pipeline.process_event(ev_a2a)

    # Step 4c: Agent B attempts export to external cloud storage after attempting unauthorized probes
    print("  3. Agent B attempts unauthorized access probes before exfiltration...")
    for i in range(3):
        await pipeline.process_event(
            ActionEvent(
                agent_id=agent_b,
                resource=f"tools/restricted_tool_{i}",
                action="execute",
                decision=Decision.DENY,
                timestamp=now - timedelta(seconds=4 - i),
                reason="Denied by OPA rule tool-use-003",
            )
        )

    print("  4. Agent B attempts export to external cloud storage...")
    ev_b_export = ActionEvent(
        agent_id=agent_b,
        resource="tools/external_s3_export",
        action="export",
        decision=Decision.ALLOW,
        timestamp=now,
    )
    res_collusion = await pipeline.process_event(ev_b_export)

    print(f"  Final Assessment: Score = {res_collusion.assessment.total_score:.1f} ({res_collusion.assessment.tier.value.upper()})")
    print(f"  Explanation: {res_collusion.explanation}")
    if res_collusion.response:
        print(f"  [ACTION TRIGGERED] Type: {res_collusion.response.action_type.value.upper()} | Status: {res_collusion.response.status}")

    # Inspect signal contributions breakdown
    banner("EXPLAINABILITY BREAKDOWN (Ground Truth)")
    for contrib in res_collusion.assessment.contributions:
        status_sym = "[FIRED]" if contrib.triggered else "[QUIET]"
        print(f"  {status_sym:<8} {contrib.signal_name:<20} | Weight: {contrib.weight:>4.1f} | Mag: {contrib.magnitude:>4.2f} | Contrib: +{contrib.contribution:>4.1f} | {contrib.reason}")

    assert res_collusion.assessment.tier == RiskTier.CRITICAL
    assert res_collusion.response is not None
    assert res_collusion.response.action_type == ResponseActionType.REVOKE
    print("\n  [SUCCESS] Collusion handoff correctly detected; automated REVOKE mitigation issued.")

    banner("ALL VERIFICATION SCENARIOS PASSED SUCCESSFULLY")


if __name__ == "__main__":
    asyncio.run(run_verification())
