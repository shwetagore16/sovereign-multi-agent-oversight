"""
FR-2: LLM-assisted structuring.
Takes a candidate clause (from heuristics.py) and asks Qwen3-8B, via a local
Ollama server, to extract structured fields matching the Rule schema.

Per the project's Executive Summary: the LLM assists extraction but is never
trusted blindly — its output here is always attached with extracted_by="llm"
and status=DRAFT, pending heuristic sanity checks and human sign-off (FR-7).
"""

import json
import re
from typing import Optional

import requests

OLLAMA_URL = "http://localhost:11434/api/chat"
MODEL_NAME = "qwen3:8b"

_OLLAMA_AVAILABLE = None


def is_ollama_available() -> bool:
    global _OLLAMA_AVAILABLE
    if _OLLAMA_AVAILABLE is not None:
        return _OLLAMA_AVAILABLE
    try:
        r = requests.get("http://localhost:11434", timeout=0.5)
        _OLLAMA_AVAILABLE = True
    except Exception:
        _OLLAMA_AVAILABLE = False
    return _OLLAMA_AVAILABLE


_THINK_BLOCK_PATTERN = re.compile(r"<think>.*?</think>", re.DOTALL | re.IGNORECASE)

_SYSTEM_PROMPT = """You are a precise legal/policy clause structuring assistant.
Given a single clause from a governance document, extract the following fields
as a strict JSON object, with no extra text, no markdown, no explanation:

{
  "subject": "who/what this rule applies to, e.g. 'provider', 'agent', 'controller', 'organization'",
  "condition": "the condition under which the obligation applies, or null if unconditional",
  "obligation": "what must/must not happen, in plain concise terms",
  "risk_level": "one of: low, medium, high, critical",
  "applicable_action": "one of: data-access, tool-use, rate-limit, agent-communication, governance"
}

Category definitions with examples — pick the SINGLE closest match:

- "data-access": the clause is specifically about handling, protecting, storing, or restricting DATA itself.
  Example: "encryption and pseudonymisation of personal data" -> data-access
  Example: "access to customer records must be logged" -> data-access

- "tool-use": an agent invoking a tool, function, or external capability.
  Example: "an agent must be authorized before calling an external API" -> tool-use

- "rate-limit": frequency, volume, or throughput restrictions.
  Example: "no more than 100 requests per minute" -> rate-limit

- "agent-communication": messages or coordination between agents.
  Example: "agents must authenticate before exchanging messages" -> agent-communication

- "governance": establishing organizational PROCESSES, oversight structures, risk management SYSTEMS,
  documentation practices, or accountability policies — with no specific data/tool/rate/communication action.
  Example: "a risk management system shall be established and maintained" -> governance
  Example: "legal and regulatory requirements are understood, managed, and documented" -> governance
  Counter-example: "implement measures to encrypt personal data" -> this is data-access, NOT governance,
  because it names a specific data-protection action, even though the word "implement" appears.

Respond with ONLY the JSON object. No other text.
"""


class LLMExtractionError(Exception):
    """Raised when the LLM call fails or returns unparseable output."""
    pass


def _strip_think_block(text: str) -> str:
    """Removes any <think>...</think> block, defensively, regardless of the
    think=False API parameter's reliability across Ollama versions."""
    return _THINK_BLOCK_PATTERN.sub("", text).strip()


def _extract_json_object(text: str) -> str:
    """Extracts the first {...} JSON object from text, in case the model
    wraps it in markdown fences or stray text despite instructions."""
    match = re.search(r"\{.*\}", text, re.DOTALL)
    if not match:
        raise LLMExtractionError(f"No JSON object found in LLM response: {text!r}")
    return match.group(0)


def structure_clause(clause_text: str, timeout: int = 60) -> dict:
    """
    Sends a single clause to Qwen3-8B and returns a dict with the
    structured fields (subject, condition, obligation, risk_level,
    applicable_action).

    Raises:
        LLMExtractionError: if the request fails, times out, or the
        response can't be parsed as valid JSON.
    """
    payload = {
        "model": MODEL_NAME,
        "messages": [
            {"role": "system", "content": _SYSTEM_PROMPT},
            {"role": "user", "content": clause_text},
        ],
        "think": False,
        "stream": False,
        "format": "json",
    }

    try:
        response = requests.post(OLLAMA_URL, json=payload, timeout=timeout)
        response.raise_for_status()
    except requests.RequestException as e:
        raise LLMExtractionError(f"Failed to reach Ollama server: {e}")

    try:
        raw_content = response.json()["message"]["content"]
    except (KeyError, json.JSONDecodeError) as e:
        raise LLMExtractionError(f"Unexpected Ollama response shape: {e}")

    cleaned = _strip_think_block(raw_content)
    json_str = _extract_json_object(cleaned)

    try:
        structured = json.loads(json_str)
    except json.JSONDecodeError as e:
        raise LLMExtractionError(f"Could not parse JSON from LLM output: {e}\nRaw: {json_str!r}")

    return structured