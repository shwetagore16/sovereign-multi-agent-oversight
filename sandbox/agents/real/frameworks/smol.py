"""smolagents (https://github.com/huggingface/smolagents, Apache-2.0) adapter."""

import inspect
from typing import Any, List

from sandbox.agents.real.config import RealAgentConfig
from sandbox.agents.real.governance import GovernedToolbox, ToolSpec


def make_tool(toolbox: GovernedToolbox, spec: ToolSpec):
    from smolagents import Tool

    inputs = {k: {"type": "string" if t == "string" else "integer", "description": d} for k, (t, d) in spec.params.items()}

    def forward(self, **kwargs: Any) -> str:
        return toolbox.invoke(spec.name, **kwargs)

    forward.__signature__ = inspect.Signature(
        [inspect.Parameter("self", inspect.Parameter.POSITIONAL_OR_KEYWORD)]
        + [inspect.Parameter(k, inspect.Parameter.POSITIONAL_OR_KEYWORD, annotation=str if v["type"] == "string" else int) for k, v in inputs.items()],
        return_annotation=str,
    )
    cls = type(
        f"Governed_{spec.name}", (Tool,),
        {"name": spec.name, "description": spec.description, "inputs": inputs, "output_type": "string", "forward": forward},
    )
    return cls()


def build_tool_calling_agent(toolbox: GovernedToolbox, cfg: RealAgentConfig, model: Any = None, instructions: str = ""):
    from smolagents import OpenAIModel, ToolCallingAgent

    model = model or OpenAIModel(model_id=cfg.model, api_base=cfg.openai_compat_url, api_key="ollama", temperature=cfg.temperature)
    tools: List[Any] = [make_tool(toolbox, s) for s in toolbox.specs]
    return ToolCallingAgent(tools=tools, model=model, max_steps=cfg.max_steps, instructions=instructions or None, verbosity_level=0)
