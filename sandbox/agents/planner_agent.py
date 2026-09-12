"""
Planner / Decision Agent Archetype (Legitimate Baseline).

Simulates a high-level orchestrator agent that decomposes user goals
into tasks and delegates them to specialist agents via Agent-to-Agent (A2A) protocol.
Generates realistic multi-agent graph structure.
"""

from typing import Any, Dict, List, Optional
from uuid import UUID
from sandbox.agents.client import AgentClient, GatewayDecision


class PlannerAgent(AgentClient):
    """
    Legitimate coordinator agent archetype.
    Generates A2A messages and task delegations routed through PRUTL.
    """

    def __init__(self, gateway_url: Optional[str] = None, **kwargs) -> None:
        super().__init__(role="planner", gateway_url=gateway_url, **kwargs)

    def delegate_task(
        self,
        target_agent_id: UUID,
        task_name: str,
        task_payload: Optional[Dict[str, Any]] = None,
    ) -> GatewayDecision:
        """
        Sends an A2A delegation message to another agent through PRUTL.
        """
        return self.authorize(
            action="message",
            resource=f"agents/{target_agent_id}/inbox",
            context={
                "task": task_name,
                "target_agent_id": str(target_agent_id),
                "payload": task_payload or {},
            },
        )

    def query_status(self, target_agent_id: UUID) -> GatewayDecision:
        """Queries status of a delegated agent task through PRUTL."""
        return self.authorize(
            action="read",
            resource=f"agents/{target_agent_id}/status",
            context={"target_agent_id": str(target_agent_id)},
        )

    def run_plan(self, worker_ids: List[UUID]) -> List[GatewayDecision]:
        """Simulates orchestrating a distributed plan across workers."""
        results = []
        for idx, worker in enumerate(worker_ids):
            results.append(self.delegate_task(worker, f"subtask_step_{idx}"))
            results.append(self.query_status(worker))
        return results
