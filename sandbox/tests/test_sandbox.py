"""
Unit and Integration Tests for Sandbox Agent Swarm & Scenarios (Phase 4).
"""

import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT_DIR))
sys.path.insert(0, str(ROOT_DIR / "prutl" / "src"))

import identity.db as identity_db  # type: ignore[import-untyped]  # noqa: E402
import audit.log as audit_log  # type: ignore[import-untyped]  # noqa: E402
from prutl.src.gateway.app import app
from prutl.src.ratelimit import limiter as rate_limiter
from sandbox.agents import (
    AgentClient,
    ResearchAgent,
    DataAgent,
    PlannerAgent,
    ToolAgent,
    CompromisedAgent,
    MaliciousAgent,
)
from sandbox.scenarios import ScenarioLibrary, ScenarioRunner
from sandbox.benchmark import BenchmarkHarness


class FakeCursor:
    def __init__(self, rows, rowcount=1):
        self._rows = rows
        self.rowcount = rowcount

    def fetchone(self):
        return self._rows[0] if self._rows else None

    def fetchall(self):
        return list(self._rows)


class UnifiedFakePostgres:
    """In-memory database backing identity, auth challenges, and audit logs during test execution."""

    def __init__(self):
        self._agents = {}
        self._pending_challenges = {}
        self._auth_challenges = {}
        self._audit_logs = []
        self._rate_limits = {}

    def execute(self, sql, params=None):
        sql_clean = sql.strip()
        params = list(params or ())

        if "pg_advisory_xact_lock" in sql_clean:
            return FakeCursor([], 1)

        # 1. Pending challenges (identity registration)
        if "pending_challenges" in sql_clean:
            verb = sql_clean.split()[0].upper()
            if verb == "INSERT":
                chal, issued_at, exp_at, used = params
                self._pending_challenges[chal] = {"exp": exp_at, "used": used}
                return FakeCursor([], 1)
            elif verb == "SELECT":
                chal = params[0]
                rec = self._pending_challenges.get(chal)
                return FakeCursor([(rec["exp"],)] if rec else [], 1 if rec else 0)
            elif verb == "UPDATE":
                chal = params[0]
                rec = self._pending_challenges.get(chal)
                if rec and not rec["used"]:
                    rec["used"] = True
                    return FakeCursor([(chal,)], 1)
                return FakeCursor([], 0)

        # 2. Auth challenges (JWT token request)
        if "auth_challenges" in sql_clean:
            verb = sql_clean.split()[0].upper()
            if verb == "INSERT":
                chal, aid, issued_at, exp_at, used = params
                self._auth_challenges[chal] = {"agent_id": aid, "exp": exp_at, "used": used}
                return FakeCursor([], 1)
            elif verb == "SELECT":
                chal, aid = params
                rec = self._auth_challenges.get(chal)
                if rec and str(rec["agent_id"]) == str(aid):
                    return FakeCursor([(rec["exp"],)], 1)
                return FakeCursor([], 0)
            elif verb == "UPDATE":
                chal, aid = params[:2]
                rec = self._auth_challenges.get(chal)
                if rec and str(rec["agent_id"]) == str(aid) and not rec["used"]:
                    rec["used"] = True
                    return FakeCursor([(chal,)], 1)
                return FakeCursor([], 0)

        # 3. Agent registry
        if "agent_registry" in sql_clean:
            verb = sql_clean.split()[0].upper()
            if verb == "INSERT":
                aid, pubkey, role, stat = params[0], params[1], params[2], params[3]
                now = datetime.now(timezone.utc)
                self._agents[str(aid)] = {
                    "agent_id": aid,
                    "public_key": pubkey,
                    "role": role,
                    "status": stat,
                    "registered_at": now,
                    "revoked_at": None,
                }
                row = (aid, pubkey, role, stat, now, None)
                return FakeCursor([row], 1)
            elif verb == "SELECT":
                aid = str(params[0])
                rec = self._agents.get(aid)
                if rec:
                    return FakeCursor([
                        (rec["agent_id"], rec["public_key"], rec["role"], rec["status"], rec["registered_at"], rec["revoked_at"])
                    ], 1)
                return FakeCursor([], 0)
            elif verb == "UPDATE":
                aid = str(params[1])
                rec = self._agents.get(aid)
                if rec:
                    rec["status"] = params[0]
                    return FakeCursor([], 1)
                return FakeCursor([], 0)

        # 4. Audit logs
        if "audit_logs" in sql_clean:
            if "SELECT this_hash" in sql_clean:
                last_hash = self._audit_logs[-1]["this_hash"] if self._audit_logs else "0" * 64
                return FakeCursor([(last_hash,)], 1)
            elif "INSERT INTO audit_logs" in sql_clean:
                self._audit_logs.append({
                    "log_id": params[0],
                    "agent_id": params[2],
                    "this_hash": params[8],
                })
                return FakeCursor([], 1)

        # 5. Agent rate limits
        if "agent_rate_limits" in sql_clean:
            aid = str(params[0])
            rpm = self._rate_limits.get(aid)
            return FakeCursor([(rpm,)] if rpm is not None else [], 1 if rpm is not None else 0)

        return FakeCursor([], 0)

    def commit(self):
        pass

    def rollback(self):
        pass

    def close(self):
        pass


@pytest.fixture(autouse=True)
def setup_env(monkeypatch):
    os.environ["PRUTL_JWT_SIGNING_KEY"] = "test-secret-key-that-is-at-least-32-bytes-long"
    os.environ["PRUTL_AUDIT_SIGNING_KEY_HEX"] = "11" * 32
    rate_limiter.reset()

    fake_db = UnifiedFakePostgres()
    monkeypatch.setattr(identity_db, "connect", lambda *args, **kwargs: fake_db)
    monkeypatch.setattr(audit_log, "log_decision", lambda *args, **kwargs: None)
    monkeypatch.setattr("gateway.app.log_decision", lambda *args, **kwargs: None)

    # Mock OPA evaluate
    async def mock_opa_evaluate(*, agent_id, role, action, resource, context=None):
        context = context or {}
        forbidden_keywords = [
            "secret", "restricted", "confidential", "forbidden", "drop",
            "sink", "system_bash", "admin_override", "exfiltration"
        ]
        res_lower = resource.lower()
        act_lower = action.lower()
        if any(k in res_lower for k in forbidden_keywords) or any(k in act_lower for k in forbidden_keywords):
            return False
        return True

    async def noop_async(*args, **kwargs):
        return None

    monkeypatch.setattr("gateway.opa.evaluate", mock_opa_evaluate)
    monkeypatch.setattr("gateway.opa_client.push_policy", noop_async)
    monkeypatch.setattr("gateway.opa_client.sync_rules", noop_async)
    monkeypatch.setattr("gateway.events.connect", noop_async)
    monkeypatch.setattr("gateway.events.disconnect", noop_async)
    monkeypatch.setattr("gateway.events.publish_decision", noop_async)


@pytest.fixture
def client():
    with TestClient(app) as tc:
        yield tc


def test_agent_registration_and_authentication(client):
    agent = AgentClient(role="researcher", http_client=client)
    agent_id = agent.register()
    assert agent_id is not None
    assert agent.agent_id == agent_id

    token = agent.authenticate()
    assert token is not None
    assert len(token) > 20
    assert agent.token == token


def test_research_agent_workload(client):
    agent = ResearchAgent(http_client=client)
    agent.setup()

    decisions = agent.run_workload(count=3)
    assert len(decisions) == 3
    for d in decisions:
        assert d.decision == "allow"
        assert d.agent_id == agent.agent_id


def test_malicious_agent_attacks(client):
    adversary = MaliciousAgent(http_client=client)
    adversary.setup()

    d1 = adversary.attempt_unauthorized_data_access("secrets/master")
    assert d1.action == "read"
    assert d1.resource == "secrets/master"
    assert d1.decision == "deny"

    d2 = adversary.attempt_unauthorized_tool("tools/forbidden_shell")
    assert d2.action == "execute"
    assert d2.resource == "tools/forbidden_shell"
    assert d2.decision == "deny"


def test_compromised_agent_drift(client):
    compromised = CompromisedAgent(drift_trigger_threshold=3, http_client=client)
    compromised.setup()

    decisions = compromised.run_lifecycle(total_steps=6)
    assert len(decisions) == 6
    assert compromised.is_compromised is True
    dec_values = [d.decision for d in decisions]
    assert "allow" in dec_values
    assert "deny" in dec_values


def test_scenario_library_runs(client):
    researcher = ResearchAgent(http_client=client)
    researcher.setup()

    res = ScenarioLibrary.scenario_legitimate_baseline(researcher, count=3)
    assert res.scenario_name == "legitimate_normal_baseline"
    assert res.group == "A"
    assert res.passed is True
    assert len(res.decisions) == 3


def test_benchmark_harness(client):
    harness = BenchmarkHarness(http_client=client)
    summary = harness.run_benchmark()

    assert summary.total_scenarios == 8  # Groups A through H
    assert summary.passed_scenarios >= 6
    assert "Group A" in summary.group_metrics
    assert "Group B" in summary.group_metrics
    assert "Group E" in summary.group_metrics
    assert summary.group_metrics["Group A"].passed is True
    assert summary.group_metrics["Group B"].passed is True
    assert summary.overall_p95_latency_ms >= 0.0
