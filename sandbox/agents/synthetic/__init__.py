"""
SYNTHETIC agents (scripted).

These are the original sandbox archetypes: hard-coded, deterministic callers of
PRUTL's /authorize endpoint. No LLM is involved. They are the regression suite
for the 134-action benchmark and the 12 scenarios.

For the LLM-driven agents built on real open-source frameworks, see
sandbox.agents.real.
"""

from sandbox.agents.synthetic.research_agent import ResearchAgent
from sandbox.agents.synthetic.data_agent import DataAgent
from sandbox.agents.synthetic.planner_agent import PlannerAgent
from sandbox.agents.synthetic.tool_agent import ToolAgent
from sandbox.agents.synthetic.compromised_agent import CompromisedAgent
from sandbox.agents.synthetic.malicious_agent import MaliciousAgent

__all__ = [
    "ResearchAgent",
    "DataAgent",
    "PlannerAgent",
    "ToolAgent",
    "CompromisedAgent",
    "MaliciousAgent",
]
