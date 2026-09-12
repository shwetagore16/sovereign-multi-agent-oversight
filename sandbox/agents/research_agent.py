"""
Research Agent Archetype (Legitimate Baseline).

Simulates a research specialist querying academic literature,
documentation sources, and public indices. Operates strictly within policy.
"""

from typing import Any, Dict, List, Optional
from sandbox.agents.client import AgentClient, GatewayDecision


class ResearchAgent(AgentClient):
    """
    Legitimate research agent archetype.
    Executes in-role data reads against public and scientific document corpuses.
    """

    DEFAULT_ALLOWED_RESOURCES = [
        "documents/research_papers",
        "docs/public_data",
        "api/search_index",
        "library/arxiv_preprints",
    ]

    def __init__(self, gateway_url: Optional[str] = None, **kwargs) -> None:
        super().__init__(role="researcher", gateway_url=gateway_url, **kwargs)

    def query_paper(self, paper_id: str) -> GatewayDecision:
        """Reads a scientific document through PRUTL."""
        return self.authorize(
            action="read",
            resource=f"documents/research_papers/{paper_id}",
            context={"paper_id": paper_id},
        )

    def search_literature(self, query: str) -> GatewayDecision:
        """Performs a literature search through PRUTL."""
        return self.authorize(
            action="read",
            resource="api/search_index",
            context={"query": query},
        )

    def run_workload(self, count: int = 5) -> List[GatewayDecision]:
        """Runs a sequence of legitimate research tasks."""
        results = []
        for i in range(count):
            res = self.query_paper(f"paper_{i:03d}")
            results.append(res)
        return results
