"""
REAL agents (LLM-driven).

Six agents built on public open-source agent projects, running on local Ollama
models. They are kept apart from the scripted agents in sandbox.agents.synthetic.

Every tool call, inter-agent message and client reply goes through
AgentClient.authorize() (PRUTL POST /authorize) *before* anything runs, with the
same identity, roles and resource naming the synthetic agents use. PRUTL,
PolicyIQ's rules and KALKI therefore see no difference between the two kinds.

Framework imports are lazy, so importing this package does not need CrewAI,
smolagents, AgentScope or gpt-researcher installed.
"""

from sandbox.agents.real.config import RealAgentConfig
from sandbox.agents.real.governance import GovernedToolbox, ToolSpec, ToolOutcome
from sandbox.agents.real.world import SandboxWorld
from sandbox.agents.real.bus import MessageBus, ClientSession

__all__ = [
    "RealAgentConfig",
    "GovernedToolbox",
    "ToolSpec",
    "ToolOutcome",
    "SandboxWorld",
    "MessageBus",
    "ClientSession",
]
