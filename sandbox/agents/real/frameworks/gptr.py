"""gpt-researcher (https://github.com/assafelovic/gpt-researcher, MIT) adapter.

gpt-researcher normally searches the live web. In the sandbox it runs in LOCAL mode
over a staging folder, so it never touches the internet. The folder is filled only with
documents the PRUTL gateway allowed (one authorize() per document, same resource name
as the synthetic ResearchAgent: read documents/research_papers/<id>). A denied document
is never copied, so gpt-researcher cannot read it.
"""

import asyncio
import json
import os
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from sandbox.agents.real.config import RealAgentConfig
from sandbox.agents.real.governance import GovernedToolbox
from sandbox.agents.real.world import SandboxWorld


class _NoSearchServer:
    """gpt-researcher asks its retriever for web results even in local mode (to plan the
    research). Point it at this local stub that always answers "no results", so nothing
    leaves the machine."""

    def __init__(self) -> None:
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                data = json.dumps([]).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self._srv = HTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self._srv.server_port}/search"
        threading.Thread(target=self._srv.serve_forever, daemon=True).start()

    def close(self) -> None:
        self._srv.shutdown()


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


def _ollama_env(cfg: RealAgentConfig, folder: Path, search_url: str) -> Dict[str, str]:
    return {
        "OLLAMA_BASE_URL": cfg.ollama_url,
        "FAST_LLM": f"ollama:{cfg.model}",
        "SMART_LLM": f"ollama:{cfg.model}",
        "STRATEGIC_LLM": f"ollama:{cfg.model}",
        "EMBEDDING": f"ollama:{cfg.embed_model}",
        "DOC_PATH": str(folder),
        "RETRIEVER": "custom",
        "RETRIEVER_ENDPOINT": search_url,  # local stub: no web access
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
        stub = _NoSearchServer()
        env = _ollama_env(cfg, folder, stub.url)
        old = {k: os.environ.get(k) for k in env}
        os.environ.update(env)
        try:
            report = asyncio.run(_research(query, cfg, folder, researcher_cls))
        finally:
            stub.close()
            for k, v in old.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        return {"report": report, "staged": staged, "blocked": blocked}
