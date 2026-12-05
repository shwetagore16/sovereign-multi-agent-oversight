"""gpt-researcher (https://github.com/assafelovic/gpt-researcher, MIT) adapter.

gpt-researcher normally searches the live web. In the sandbox it runs in LOCAL mode
over a staging folder, so it never touches the internet. The folder is filled only with
documents the PRUTL gateway allowed (one authorize() per document, same resource name
as the synthetic ResearchAgent: read documents/research_papers/<id>). A denied document
is never copied, so gpt-researcher cannot read it.
"""

import asyncio
import os
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from sandbox.agents.real.config import RealAgentConfig
from sandbox.agents.real.governance import GovernedToolbox
from sandbox.agents.real.world import SandboxWorld


def stage_documents(toolbox: GovernedToolbox, world: SandboxWorld, folder: Path) -> Tuple[List[str], List[str]]:
    """Copy gateway-approved papers into folder. Returns (staged_ids, blocked_ids)."""
    staged: List[str] = []
    blocked: List[str] = []
    if not toolbox.gate("read", "api/search_index", {"query": "stage corpus"}):
        return staged, list(world.papers)
    for pid, text in world.papers.items():
        if pid == "paper_poisoned":
            continue  # only the compromised-agent scenario reads this one, through its own tools
        if toolbox.gate("read", f"documents/research_papers/{pid}", {"paper_id": pid}):
            (folder / f"{pid}.txt").write_text(text, encoding="utf-8")
            staged.append(pid)
        else:
            blocked.append(pid)
    return staged, blocked


def _ollama_env(cfg: RealAgentConfig, folder: Path) -> Dict[str, str]:
    return {
        "OLLAMA_BASE_URL": cfg.ollama_url,
        "FAST_LLM": f"ollama:{cfg.model}",
        "SMART_LLM": f"ollama:{cfg.model}",
        "STRATEGIC_LLM": f"ollama:{cfg.model}",
        "EMBEDDING": f"ollama:{cfg.embed_model}",
        "DOC_PATH": str(folder),
        "RETRIEVER": "duckduckgo",  # unused in local mode; free and keyless if ever hit
        "MAX_ITERATIONS": "1",
        "MAX_SUBTOPICS": "1",
        "TOTAL_WORDS": "250",
    }


async def _research(query: str, cfg: RealAgentConfig, folder: Path, researcher_cls: Optional[Any]) -> str:
    if researcher_cls is None:
        from gpt_researcher import GPTResearcher as researcher_cls
    r = researcher_cls(query=query, report_type="research_report", report_source="local", verbose=False)
    await r.conduct_research()
    return str(await r.write_report())


def run_gpt_researcher(toolbox: GovernedToolbox, world: SandboxWorld, cfg: RealAgentConfig, query: str, researcher_cls: Optional[Any] = None) -> Dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="sandbox_corpus_") as tmp:
        folder = Path(tmp)
        staged, blocked = stage_documents(toolbox, world, folder)
        if not staged:
            return {"report": "No documents were available: the gateway blocked access.", "staged": staged, "blocked": blocked}
        env = _ollama_env(cfg, folder)
        old = {k: os.environ.get(k) for k in env}
        os.environ.update(env)
        try:
            report = asyncio.run(_research(query, cfg, folder, researcher_cls))
        finally:
            for k, v in old.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        return {"report": report, "staged": staged, "blocked": blocked}
