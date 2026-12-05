"""CrewAI (https://github.com/crewAIInc/crewAI, MIT) adapter."""

import os
from typing import Any, List, Optional, Type

from sandbox.agents.real.config import RealAgentConfig
from sandbox.agents.real.governance import GovernedToolbox, ToolSpec


# No telemetry, no tracing prompts (keeps runs offline and non-interactive).
for _k, _v in (("CREWAI_DISABLE_TELEMETRY", "true"), ("OTEL_SDK_DISABLED", "true"), ("CREWAI_TRACING_ENABLED", "false")):
    os.environ.setdefault(_k, _v)


def make_tool(toolbox: GovernedToolbox, spec: ToolSpec):
    from crewai.tools import BaseTool
    from pydantic import Field, create_model

    fields = {k: (str if t == "string" else int, Field(..., description=d)) for k, (t, d) in spec.params.items()}
    schema = create_model(f"{spec.name}_args", **fields)

    def _run(self, **kwargs: Any) -> str:
        return toolbox.invoke(spec.name, **kwargs)

    cls = type(
        f"Governed_{spec.name}", (BaseTool,),
        {
            "__module__": __name__, "__annotations__": {"name": str, "description": str, "args_schema": Type},
            "name": spec.name, "description": spec.description, "args_schema": schema, "_run": _run,
        },
    )
    return cls()


def build_llm(cfg: RealAgentConfig):
    from crewai import LLM

    return LLM(model=f"openai/{cfg.model}", base_url=cfg.openai_compat_url, api_key="ollama", temperature=cfg.temperature)


def run_crew_agent(
    toolbox: GovernedToolbox, cfg: RealAgentConfig, *, role: str, goal: str, backstory: str, task: str,
    expected_output: str = "A short plain-text answer.", llm: Optional[Any] = None,
) -> str:
    from crewai import Agent, Crew, Process, Task

    agent = Agent(
        role=role, goal=goal, backstory=backstory, llm=llm or build_llm(cfg),
        tools=[make_tool(toolbox, s) for s in toolbox.specs],
        allow_delegation=False, verbose=False, max_iter=cfg.max_steps,
    )
    t = Task(description=task, expected_output=expected_output, agent=agent)
    crew = Crew(agents=[agent], tasks=[t], process=Process.sequential, verbose=False)
    return str(crew.kickoff())
