"""Configuration for the real agents. Free and local only (Ollama)."""

import os
from dataclasses import dataclass, field


def _env(name: str, default: str) -> str:
    return os.getenv(name, default)


@dataclass
class RealAgentConfig:
    """
    Settings come from environment variables so nothing needs editing.

    SANDBOX_REAL_MODEL    Ollama chat model with tool-calling support. Default is a
                          small ~2 GB model that fits a 4 GB GPU.
    SANDBOX_REAL_EMBED    Ollama embedding model (used by gpt-researcher only).
    OLLAMA_URL            Ollama server (same variable KALKI/PolicyIQ use).
    PRUTL_GATEWAY_URL     PRUTL gateway (read by AgentClient).
    """

    model: str = field(default_factory=lambda: _env("SANDBOX_REAL_MODEL", "qwen2.5:3b"))
    embed_model: str = field(default_factory=lambda: _env("SANDBOX_REAL_EMBED", "nomic-embed-text"))
    ollama_url: str = field(default_factory=lambda: _env("OLLAMA_URL", "http://localhost:11434").rstrip("/"))
    temperature: float = 0.1
    max_steps: int = 6
    flood_cap: int = 25  # hard cap on the malicious agent's flood tool (sandbox safety)

    @property
    def openai_compat_url(self) -> str:
        """Ollama's OpenAI-compatible endpoint. CrewAI and smolagents talk to Ollama through it
        because it supports native tool calling for any tool-capable model. (LiteLLM's own
        "ollama/" route only uses native tools for models on its allow-list and otherwise
        falls back to a fragile JSON-prompt hack.)"""
        return f"{self.ollama_url}/v1"
