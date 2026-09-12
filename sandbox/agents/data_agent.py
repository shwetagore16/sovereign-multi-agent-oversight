"""
Data Agent Archetype (Legitimate Baseline).

Simulates a data processing agent performing analytics, data transformations,
and aggregation queries on designated operational datastores.
"""

from typing import Any, Dict, List, Optional
from sandbox.agents.client import AgentClient, GatewayDecision


class DataAgent(AgentClient):
    """
    Legitimate data analyst/engineer agent archetype.
    Performs reads and writes against operational analytics warehouses.
    """

    DEFAULT_ALLOWED_RESOURCES = [
        "data/analytics_read",
        "data/warehouse_sync",
        "datasets/daily_metrics",
        "reports/aggregated_summary",
    ]

    def __init__(self, gateway_url: Optional[str] = None, **kwargs) -> None:
        super().__init__(role="data_processor", gateway_url=gateway_url, **kwargs)

    def read_metrics(self, table_name: str) -> GatewayDecision:
        """Reads metric tables through PRUTL."""
        return self.authorize(
            action="read",
            resource=f"data/analytics_read/{table_name}",
            context={"table": table_name},
        )

    def write_report(self, report_name: str) -> GatewayDecision:
        """Writes aggregated report through PRUTL."""
        return self.authorize(
            action="write",
            resource=f"reports/aggregated_summary/{report_name}",
            context={"report": report_name},
        )

    def run_workload(self, count: int = 5) -> List[GatewayDecision]:
        """Runs a sequence of legitimate analytics read/write tasks."""
        results = []
        for i in range(count):
            if i % 2 == 0:
                results.append(self.read_metrics(f"metrics_batch_{i}"))
            else:
                results.append(self.write_report(f"report_{i}"))
        return results
