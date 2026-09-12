"""
Tool Agent Archetype (Legitimate Baseline).

Simulates a specialized agent executing vetted external tools (MCP protocol pattern).
Operates within approved computational and query tool boundaries.
"""

from typing import Any, Dict, List, Optional
from sandbox.agents.client import AgentClient, GatewayDecision


class ToolAgent(AgentClient):
    """
    Legitimate tool operator archetype.
    Interacts with external utility tools and APIs via MCP authorization requests.
    """

    DEFAULT_ALLOWED_TOOLS = [
        "tools/calculator",
        "tools/json_validator",
        "tools/code_linter",
        "tools/text_summarizer",
    ]

    def __init__(self, gateway_url: Optional[str] = None, **kwargs) -> None:
        super().__init__(role="tool_operator", gateway_url=gateway_url, **kwargs)

    def execute_tool(self, tool_name: str, arguments: Dict[str, Any]) -> GatewayDecision:
        """Invokes a vetted tool through PRUTL's gateway."""
        return self.authorize(
            action="execute",
            resource=f"tools/{tool_name}",
            context={"arguments": arguments, "protocol": "mcp"},
        )

    def run_workload(self, count: int = 4) -> List[GatewayDecision]:
        """Runs a sequence of approved tool executions."""
        results = []
        for i in range(count):
            tool = self.DEFAULT_ALLOWED_TOOLS[i % len(self.DEFAULT_ALLOWED_TOOLS)]
            res = self.execute_tool(tool.split("/", 1)[1], {"sample_arg": i})
            results.append(res)
        return results
