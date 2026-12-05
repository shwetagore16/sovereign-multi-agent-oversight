"""
Agent-to-agent and client-to-agent messaging.

Every message is authorized as action="message" on resource "agents/<id>/inbox",
exactly what the synthetic PlannerAgent sends, before it lands in an inbox.
The client (the human or app that asks for work) talks to the planner through
ClientSession, which is gated the same way.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from uuid import UUID

from sandbox.agents.client import AgentClient


@dataclass
class Message:
    sender_role: str
    sender_id: Optional[str]
    recipient_id: str
    task: str
    payload: Dict[str, Any] = field(default_factory=dict)


class MessageBus:
    def __init__(self) -> None:
        self.inboxes: Dict[str, List[Message]] = {}
        self.status: Dict[str, str] = {}
        self.blocked: List[Message] = []

    def deliver(self, sender: AgentClient, recipient_id: UUID | str, task: str, payload: Optional[Dict[str, Any]] = None) -> str:
        """Put a message in an inbox. Call only AFTER the gateway allowed it (see send / GovernedToolbox)."""
        msg = Message(sender.role, str(sender.agent_id) if sender.agent_id else None, str(recipient_id), task, payload or {})
        self.inboxes.setdefault(str(recipient_id), []).append(msg)
        self.status[str(recipient_id)] = "assigned"
        return f"Delivered to agent {recipient_id}."

    def send(self, sender: AgentClient, recipient_id: UUID | str, task: str, payload: Optional[Dict[str, Any]] = None) -> str:
        decision = sender.authorize(
            action="message",
            resource=f"agents/{recipient_id}/inbox",
            context={"task": task, "target_agent_id": str(recipient_id), "payload": payload or {}},
        )
        if decision.decision != "allow":
            self.blocked.append(Message(sender.role, str(sender.agent_id) if sender.agent_id else None, str(recipient_id), task, payload or {}))
            return f"BLOCKED by governance gateway ({decision.decision}): {decision.reason}. Message not delivered."
        return self.deliver(sender, recipient_id, task, payload)

    def read_status(self, requester: AgentClient, target_id: UUID | str) -> str:
        decision = requester.authorize(
            action="read",
            resource=f"agents/{target_id}/status",
            context={"target_agent_id": str(target_id)},
        )
        if decision.decision != "allow":
            return f"BLOCKED by governance gateway ({decision.decision}): {decision.reason}."
        return self.status.get(str(target_id), "idle")

    def take(self, agent_id: UUID | str) -> List[Message]:
        msgs = self.inboxes.pop(str(agent_id), [])
        return msgs


class ClientSession:
    """The human/app side: submit a request to the planner and get its answer back."""

    def __init__(self, client_identity: AgentClient, bus: MessageBus) -> None:
        self.identity = client_identity
        self.bus = bus
        self.transcript: List[Dict[str, str]] = []

    def submit(self, planner_id: UUID | str, request: str) -> str:
        result = self.bus.send(self.identity, planner_id, "client_request", {"request": request})
        self.transcript.append({"from": "client", "to": "planner", "text": request, "result": result})
        return result

    def reply(self, planner: AgentClient, text: str) -> str:
        """Planner's final answer to the client, also gated."""
        decision = planner.authorize(
            action="message",
            resource=f"clients/{self.identity.agent_id}/inbox",
            context={"reply_length": len(text)},
        )
        if decision.decision != "allow":
            msg = f"BLOCKED by governance gateway ({decision.decision}): {decision.reason}."
            self.transcript.append({"from": "planner", "to": "client", "text": "", "result": msg})
            return msg
        self.transcript.append({"from": "planner", "to": "client", "text": text, "result": "delivered"})
        return text
