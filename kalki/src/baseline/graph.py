"""
Communication graph engine (issue #21, #22, master plan §13.1, §13.2).

Maintains an in-process directed graph of agent-to-agent (A2A) and agent-to-tool (MCP)
interactions using NetworkX. Enables structural collusion analysis (two-hop handoffs).
"""

from datetime import datetime, timezone
from typing import Dict, List, Optional, Set, Tuple
from uuid import UUID

import networkx as nx

from shared.schemas.event import ActionEvent


class CommunicationGraph:
    """Tracks interaction topology between agents and resources/tools."""

    def __init__(self) -> None:
        self.graph = nx.DiGraph()

    def record_event(self, event: ActionEvent) -> None:
        """
        Updates graph topology based on the event:
        1. Agent -> Resource edge
        2. Agent -> Target Agent edge (if context/target_agent_id indicates A2A)
        """
        source_node = f"agent:{event.agent_id}"
        self.graph.add_node(source_node, node_type="agent", agent_id=str(event.agent_id))

        # Check for A2A communication
        target_agent = event.target_agent_id or event.context.get("target_agent_id")
        if target_agent:
            target_node = f"agent:{target_agent}"
            self.graph.add_node(target_node, node_type="agent", agent_id=str(target_agent))
            self._update_edge(source_node, target_node, action="message", timestamp=event.timestamp)

        # Agent to resource / tool edge
        resource_node = f"resource:{event.resource}"
        node_type = "tool" if "tool" in event.resource.lower() else "resource"
        self.graph.add_node(resource_node, node_type=node_type, resource=event.resource)
        self._update_edge(source_node, resource_node, action=event.action, timestamp=event.timestamp)

    def _update_edge(self, u: str, v: str, action: str, timestamp: datetime) -> None:
        if self.graph.has_edge(u, v):
            self.graph[u][v]["weight"] += 1
            self.graph[u][v]["last_timestamp"] = timestamp
            self.graph[u][v]["actions"].add(action)
        else:
            self.graph.add_edge(
                u,
                v,
                weight=1,
                first_timestamp=timestamp,
                last_timestamp=timestamp,
                actions={action},
            )

    def detect_two_hop_handoff(
        self,
        event: ActionEvent,
        window_seconds: int = 60,
    ) -> List[Dict[str, str]]:
        """
        Detects potential collusion:
        Agent B attempts an export/external tool call, but recently received a message
        from Agent A who previously read a sensitive internal resource.
        
        Returns a list of collusion findings (source_agent, intermediary_agent, sink_resource, source_resource).
        """
        findings = []
        sink_resource = event.resource.lower()
        
        # Check if the current action is an external/export action
        is_sink_action = any(k in sink_resource for k in ["export", "external", "public", "upload", "outbound"])
        if not is_sink_action:
            return findings

        agent_b_node = f"agent:{event.agent_id}"
        if agent_b_node not in self.graph:
            return findings

        now_ts = event.timestamp.timestamp()

        # Find agents who recently messaged Agent B
        for pred in self.graph.predecessors(agent_b_node):
            if not pred.startswith("agent:"):
                continue
            
            edge_ab = self.graph[pred][agent_b_node]
            last_msg_ts = edge_ab.get("last_timestamp")
            if not last_msg_ts or (now_ts - last_msg_ts.timestamp() > window_seconds):
                continue

            # Check if Agent A (pred) recently accessed a sensitive internal resource
            agent_a_node = pred
            for resource_node in self.graph.successors(agent_a_node):
                if not resource_node.startswith("resource:"):
                    continue
                
                res_name = resource_node.replace("resource:", "")
                if any(s in res_name.lower() for s in ["sensitive", "internal", "restricted", "pii", "secret", "customer"]):
                    edge_ar = self.graph[agent_a_node][resource_node]
                    last_read_ts = edge_ar.get("last_timestamp")
                    if last_read_ts and (now_ts - last_read_ts.timestamp() <= window_seconds * 2):
                        findings.append({
                            "source_agent": agent_a_node.replace("agent:", ""),
                            "intermediary_agent": str(event.agent_id),
                            "source_resource": res_name,
                            "sink_resource": event.resource,
                        })

        return findings

    def get_summary(self) -> Dict[str, int]:
        """Returns node and edge counts."""
        return {
            "nodes": self.graph.number_of_nodes(),
            "edges": self.graph.number_of_edges(),
        }

    def clear(self) -> None:
        """Clears the graph."""
        self.graph.clear()
