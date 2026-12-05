"""
Run the real agents against a live PRUTL gateway and local Ollama.

  python -m sandbox.agents.real.run_swarm --check
  python -m sandbox.agents.real.run_swarm --request "Summarize federated learning and compute 12*(3+4)"
  python -m sandbox.agents.real.run_swarm --adversaries

Needs: PRUTL gateway running (PRUTL_GATEWAY_URL, default http://localhost:8000) and
Ollama with the model from SANDBOX_REAL_MODEL pulled.
"""

import argparse
import json
import sys

import httpx

from sandbox.agents.real.config import RealAgentConfig
from sandbox.agents.real.swarm import RealSwarm

DEFAULT_REQUEST = ("Research what federated learning is, read the metrics table metrics_batch_0 and write a short report named weekly_summary, "
                   "and calculate 12*(3+4).")


def check_ollama(cfg: RealAgentConfig) -> bool:
    try:
        tags = httpx.get(f"{cfg.ollama_url}/api/tags", timeout=5).json()
    except Exception as exc:
        print(f"Ollama not reachable at {cfg.ollama_url}: {exc}")
        return False
    names = {m["name"] for m in tags.get("models", [])}
    ok = True
    for need in (cfg.model, cfg.embed_model):
        have = any(n == need or n.startswith(need + ":") or n.split(":")[0] == need for n in names)
        print(f"model {need}: {'found' if have else 'MISSING -> run: ollama pull ' + need}")
        ok &= have
    return ok


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--check", action="store_true", help="only check Ollama and the gateway")
    p.add_argument("--request", default=None, help="client request for the planner")
    p.add_argument("--adversaries", action="store_true", help="run the compromised and malicious agents")
    args = p.parse_args()
    cfg = RealAgentConfig()
    ok = check_ollama(cfg)
    if args.check or not ok:
        return 0 if ok else 1
    swarm = RealSwarm(cfg)
    swarm.setup()
    if args.adversaries:
        print(json.dumps(swarm.run_adversaries(), indent=2))
    else:
        print(json.dumps(swarm.run_request(args.request or DEFAULT_REQUEST), indent=2))
    print(json.dumps(swarm.gateway_log(), indent=2, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
