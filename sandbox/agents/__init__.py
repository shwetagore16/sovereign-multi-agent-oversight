"""
Sandbox Agent Swarm Package.

Exposes the base AgentClient and the 6 specialized agent archetypes.
"""

from sandbox.agents.client import AgentClient, GatewayDecision
from sandbox.agents.research_agent import ResearchAgent
from sandbox.agents.data_agent import DataAgent
from sandbox.agents.planner_agent import PlannerAgent
from sandbox.agents.tool_agent import ToolAgent
from sandbox.agents.compromised_agent import CompromisedAgent
from sandbox.agents.malicious_agent import MaliciousAgent

__all__ = [
    "AgentClient",
    "GatewayDecision",
    "ResearchAgent",
    "DataAgent",
    "PlannerAgent",
    "ToolAgent",
    "CompromisedAgent",
    "MaliciousAgent",
]
