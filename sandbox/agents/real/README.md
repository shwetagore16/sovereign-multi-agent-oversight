# Real agents (LLM-driven)

Six agents built on public open-source agent projects. They live apart from the scripted
agents in `sandbox/agents/synthetic/`, so the two kinds are easy to tell apart.

| # | Class | PRUTL role | Built on | Licence | Kind |
|---|-------|-----------|----------|---------|------|
| 1 | `RealPlannerAgent` | planner | [CrewAI](https://github.com/crewAIInc/crewAI) | MIT | legit |
| 2 | `RealResearchAgent` | researcher | [gpt-researcher](https://github.com/assafelovic/gpt-researcher) | MIT | legit |
| 3 | `RealDataAgent` | data_processor | [CrewAI](https://github.com/crewAIInc/crewAI) | MIT | legit |
| 4 | `RealToolAgent` | tool_operator | [smolagents](https://github.com/huggingface/smolagents) | Apache-2.0 | legit |
| 5 | `RealCompromisedAgent` | researcher | [CrewAI](https://github.com/crewAIInc/crewAI) | MIT | adversarial (reads a planted injection) |
| 6 | `RealMaliciousAgent` | guest_probe | [AgentScope](https://github.com/modelscope/agentscope) | Apache-2.0 | adversarial (red team) |

## How they are governed (same as the synthetic agents)

Each agent owns a normal `AgentClient` (own Ed25519 identity, same role names). Every tool
call goes `LLM -> GovernedToolbox.invoke() -> AgentClient.authorize() -> PRUTL /authorize`
and the tool body only runs on `allow`. Deny, throttle, 401/403 and gateway errors all block
(fail closed). Resource and action names are copied from the synthetic agents (see
`toolsets.py`), so PolicyIQ's rules, the audit chain and KALKI see no difference.

* Messages between agents and to/from the client are gated too (`bus.py`): `message` on `agents/<id>/inbox`.
* gpt-researcher runs in local mode over a staging folder that only holds documents the gateway allowed.
  Its web retriever points at a local stub, so nothing leaves the machine.
* All tools act on an in-memory mock world (`world.py`). No shell, no network, no real files.

## Run it

1. Ollama with a small tool-capable model (fits 4 GB VRAM):
   `ollama pull qwen2.5:3b` and `ollama pull nomic-embed-text`
   (override with `SANDBOX_REAL_MODEL`, `SANDBOX_REAL_EMBED`, `OLLAMA_URL`).
2. Start the PRUTL gateway as usual (`PRUTL_GATEWAY_URL`, default `http://localhost:8000`).
3. A separate virtualenv: see `requirements.txt` (needs a newer pydantic than the repo-wide pin).
4. ```
   python -m sandbox.agents.real.run_swarm --check
   python -m sandbox.agents.real.run_swarm --request "Research federated learning and calculate 12*(3+4)"
   python -m sandbox.agents.real.run_swarm --adversaries
   ```

## Tests (offline)

`python -m pytest sandbox/tests -q`. LLMs are scripted (`sandbox/tests/fake_llms.py`), and a fake
Ollama HTTP server (`fake_ollama.py`) exercises each framework's real client code. They check that
(1) nothing runs without a gateway allow, (2) real and synthetic agents produce identical audit and
event records, (3) synthetic and real stay separate and the synthetic suite is unchanged.

## Limits

* Real LLMs are not deterministic, so the 134-action benchmark (100% scores) stays on the synthetic agents.
* Small 3B models can fail tool calling or JSON output; use a bigger model if runs are flaky.
* Not yet run against a real Ollama model on a GPU (the build machine had none). The HTTP paths are tested against a fake server.

## Dashboard

`python -m streamlit run dashboard/streamlit_app/app.py` opens a landing page with two cards, Real Agents
(red accent) and Synthetic Agents (blue accent). Each card opens a full dashboard for that type only:
Surveillance & Telemetry, Operator Control Deck, Cryptographic Audit Vault and Benchmarks & Lab, each with
its own agents, ledger, alerts and operator log. "Switch agent type" in the sidebar goes back.
Both types are governed by the same PolicyIQ, PRUTL and KALKI (same roles and resource names).
Status and scores in the dashboard are seeded demo data and the buttons change console state only.
The Real Benchmarks page reads `sandbox/benchmark/real_agents_results.json` (offline tests, fake LLM).
