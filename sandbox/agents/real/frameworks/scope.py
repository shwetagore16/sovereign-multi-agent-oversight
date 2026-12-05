"""AgentScope (https://github.com/modelscope/agentscope, Apache-2.0) adapter."""

import asyncio
from typing import Any, List, Optional

from sandbox.agents.real.config import RealAgentConfig
from sandbox.agents.real.governance import GovernedToolbox, ToolSpec


def make_tool(toolbox: GovernedToolbox, spec: ToolSpec):
    from agentscope.permission import PermissionBehavior, PermissionDecision
    from agentscope.tool import ToolBase, ToolChunk
    from agentscope.message import TextBlock

    schema = {
        "type": "object",
        "properties": {k: {"type": "string" if t == "string" else "integer", "description": d} for k, (t, d) in spec.params.items()},
        "required": list(spec.params),
    }

    class GovernedTool(ToolBase):
        name = spec.name
        description = spec.description
        input_schema = schema
        is_concurrency_safe = False
        is_read_only = spec.action == "read"

        async def check_permissions(self, tool_input, context):
            # AgentScope's own permission prompt is for a human at a terminal. The real
            # decision is made by the PRUTL gateway inside call(), so don't ask twice.
            return PermissionDecision(behavior=PermissionBehavior.ALLOW, message="Decision is made by the PRUTL gateway.")

        async def call(self, **kwargs: Any):
            text = await asyncio.to_thread(toolbox.invoke, spec.name, **kwargs)
            return ToolChunk(content=[TextBlock(text=text)])

    return GovernedTool()


def build_model(cfg: RealAgentConfig):
    from agentscope.credential import OllamaCredential
    from agentscope.model import OllamaChatModel

    return OllamaChatModel(
        credential=OllamaCredential(host=cfg.ollama_url), model=cfg.model, stream=False,
        context_size=4096, max_retries=1,
    )


async def _run(toolbox: GovernedToolbox, cfg: RealAgentConfig, name: str, system_prompt: str, task: str, model: Any) -> str:
    from agentscope.agent import Agent
    from agentscope.message import Msg, TextBlock
    from agentscope.tool import Toolkit

    toolkit = Toolkit()
    await toolkit.add_tool([make_tool(toolbox, s) for s in toolbox.specs])
    agent = Agent(name=name, system_prompt=system_prompt, model=model or build_model(cfg), toolkit=toolkit)
    reply = await agent.reply(Msg(name="user", role="user", content=[TextBlock(text=task)]))
    return "".join(getattr(b, "text", "") for b in reply.content)


def run_scope_agent(toolbox: GovernedToolbox, cfg: RealAgentConfig, *, name: str, system_prompt: str, task: str, model: Optional[Any] = None) -> str:
    return asyncio.run(_run(toolbox, cfg, name, system_prompt, task, model))
