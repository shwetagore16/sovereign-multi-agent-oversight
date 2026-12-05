"""A tiny fake Ollama server (POST /api/chat) so the REAL client code of each framework
(LiteLLM for CrewAI/smolagents, the ollama SDK for AgentScope) is exercised over HTTP
without needing Ollama, a GPU or a model download.

Behaviour: if the request offers tools and the conversation has fewer tool results than
scripted steps, reply with the next scripted tool call; otherwise reply with final text.
For CrewAI's text ReAct mode (no native tools in the request) it answers in ReAct format.
"""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Dict, List, Tuple

Steps = List[Tuple[str, Dict[str, Any]]]


class FakeOllama:
    def __init__(self, steps: Steps, final: str = "done") -> None:
        self.steps, self.final = steps, final
        self.requests: List[dict] = []
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])) or b"{}")
                if self.path.endswith("/api/chat"):
                    outer.requests.append(body)
                    msg = outer._reply(body)
                    out = {"model": body.get("model", "m"), "created_at": "2026-01-01T00:00:00Z", "message": msg,
                           "done": True, "done_reason": "stop", "total_duration": 1, "prompt_eval_count": 5, "eval_count": 5}
                    data = json.dumps(out).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                elif self.path.endswith("/api/embed") or self.path.endswith("/api/embeddings"):
                    inp = body.get("input", body.get("prompt", ""))
                    n = len(inp) if isinstance(inp, list) else 1
                    vec = [0.1, 0.2, 0.3, 0.4]
                    data = json.dumps({"model": "m", "embeddings": [vec] * n, "embedding": vec}).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                elif self.path.endswith("/v1/chat/completions"):
                    outer.requests.append(body)
                    msg = outer._reply(body)
                    calls = [{"id": f"call_{i}", "type": "function", "function": {"name": c["function"]["name"], "arguments": json.dumps(c["function"]["arguments"])}}
                             for i, c in enumerate(msg.get("tool_calls", []))]
                    m = {"role": "assistant", "content": msg.get("content") or None}
                    if calls:
                        m["tool_calls"] = calls
                    out = {"id": "chatcmpl-1", "object": "chat.completion", "created": 1, "model": body.get("model", "m"),
                           "choices": [{"index": 0, "message": m, "finish_reason": "tool_calls" if calls else "stop"}],
                           "usage": {"prompt_tokens": 5, "completion_tokens": 5, "total_tokens": 10}}
                    data = json.dumps(out).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                else:
                    self.send_response(404)
                    self.end_headers()

            def do_GET(self):
                data = json.dumps({"models": [{"name": "m"}], "version": "0"}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = HTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def _reply(self, body: dict) -> dict:
        msgs = body.get("messages", [])
        done = sum(1 for m in msgs if m.get("role") == "tool")
        if body.get("tools"):
            # count tool turns already taken: tool-result messages, or assistant turns that made a call
            def text(m):
                c = m.get("content")
                return c if isinstance(c, str) else " ".join(x.get("text", "") for x in (c or []) if isinstance(x, dict))
            done = max(
                done,
                sum(1 for m in msgs if m.get("role") == "assistant" and (m.get("tool_calls") or text(m).startswith("Calling tools"))),
            )
            if done < len(self.steps):
                name, args = self.steps[done]
                return {"role": "assistant", "content": "", "tool_calls": [{"function": {"name": name, "arguments": args}}]}
            return {"role": "assistant", "content": self.final}
        last = str(msgs[-1].get("content", "")) if msgs else ""
        if "list of strings" in last or "python list" in last.lower():  # gpt-researcher sub-queries
            return {"role": "assistant", "content": json.dumps(["what is federated learning"])}
        if '"server"' in last and "agent_role_prompt" in last:  # gpt-researcher agent choice
            return {"role": "assistant", "content": json.dumps({"server": "Research Agent", "agent_role_prompt": "You are a research assistant."})}
        if not any(m.get("role") == "system" and "Action Input" in str(m.get("content")) for m in msgs) and "Thought:" not in json.dumps(msgs):
            return {"role": "assistant", "content": self.final}
        # text ReAct (CrewAI)
        done = sum(str(m.get("content", "")).count("Observation:") for m in msgs if m.get("role") != "system")
        if done < len(self.steps):
            name, args = self.steps[done]
            return {"role": "assistant", "content": f"Thought: use a tool\nAction: {name}\nAction Input: {json.dumps(args)}"}
        return {"role": "assistant", "content": f"Thought: I now know the final answer\nFinal Answer: {self.final}"}

    def close(self) -> None:
        self.server.shutdown()
