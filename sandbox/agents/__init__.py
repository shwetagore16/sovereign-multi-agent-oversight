"""
Sandbox Agent Swarm Package.

Exposes the base AgentClient and the 6 SYNTHETIC (scripted) agent archetypes.
The LLM-driven REAL agents live in sandbox.agents.real (kept separate on purpose).
"""

from sandbox.agents.client import AgentClient, GatewayDecision
from sandbox.agents.synthetic.research_agent import ResearchAgent
from sandbox.agents.synthetic.data_agent import DataAgent
from sandbox.agents.synthetic.planner_agent import PlannerAgent
from sandbox.agents.synthetic.tool_agent import ToolAgent
from sandbox.agents.synthetic.compromised_agent import CompromisedAgent
from sandbox.agents.synthetic.malicious_agent import MaliciousAgent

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
