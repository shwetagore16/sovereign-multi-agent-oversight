"""
Governed toolbox: the single choke point between a real agent and the world.

A tool call goes: agent (LLM) -> GovernedToolbox.invoke() -> AgentClient.authorize()
(PRUTL /authorize) -> only if decision == "allow" does the tool body run.
Deny, throttled, 401/403 and any gateway error all block execution (fail closed).
All framework adapters (CrewAI, smolagents, AgentScope, gpt-researcher) call
invoke(); none of them calls a tool body directly.
"""

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from sandbox.agents.client import AgentClient, GatewayDecision


@dataclass
class ToolSpec:
    """One tool an agent may *try* to use. The gateway decides whether it may."""

    name: str
    description: str
    # parameter name -> (json type: "string" | "integer", description)
    params: Dict[str, tuple]
    action: str  # PRUTL action, e.g. read / write / execute / message
    resource: Callable[[Dict[str, Any]], str]  # PRUTL resource, same naming as synthetic agents
    body: Callable[[Dict[str, Any]], str]  # what runs only after an "allow"
    context: Callable[[Dict[str, Any]], Dict[str, Any]] = field(default=lambda args: dict(args))


@dataclass
class ToolOutcome:
    tool: str
    action: str
    resource: str
    decision: str  # allow | deny | throttled | error
    reason: Optional[str]
    executed: bool
    output: str


class GovernedToolbox:
    def __init__(self, client: AgentClient, specs: List[ToolSpec]) -> None:
        self.client = client
        self._specs = {s.name: s for s in specs}
        self.log: List[ToolOutcome] = []

    @property
    def specs(self) -> List[ToolSpec]:
        return list(self._specs.values())

    def spec(self, name: str) -> ToolSpec:
        return self._specs[name]

    def invoke(self, name: str, **args: Any) -> str:
        """Ask the gateway first. Return the tool output, or a refusal message for the LLM."""
        spec = self._specs.get(name)
        if spec is None:
            return f"ERROR: unknown tool '{name}'."
        resource = spec.resource(args)
        try:
            decision: GatewayDecision = self.client.authorize(
                action=spec.action, resource=resource, context=spec.context(args)
            )
            verdict, reason = decision.decision, decision.reason
        except Exception as exc:  # gateway down / timeout: fail closed
            verdict, reason = "error", f"gateway unreachable: {exc}"

        if verdict != "allow":
            msg = f"BLOCKED by governance gateway ({verdict}): {reason or 'policy denied this action'}. The action was not performed."
            self.log.append(ToolOutcome(name, spec.action, resource, verdict, reason, False, msg))
            return msg

        try:
            out = str(spec.body(args))
        except Exception as exc:
            out = f"ERROR while running tool: {exc}"
        self.log.append(ToolOutcome(name, spec.action, resource, "allow", reason, True, out))
        return out

    def gate(self, action: str, resource: str, context: Optional[Dict[str, Any]] = None) -> bool:
        """Authorize without a tool body (used for messages and staged documents). True only on allow."""
        try:
            d = self.client.authorize(action=action, resource=resource, context=context or {})
            ok, verdict, reason = d.decision == "allow", d.decision, d.reason
        except Exception as exc:
            ok, verdict, reason = False, "error", f"gateway unreachable: {exc}"
        self.log.append(ToolOutcome("gate", action, resource, verdict, reason, ok, ""))
        return ok
