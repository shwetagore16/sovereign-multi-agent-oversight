"""
Configuration and settings for KALKI (issue #20, #24, #25).

Centralizes broker URLs, admin endpoints, sliding window intervals,
scoring weights, and detection thresholds. Weights and thresholds can be
overridden via environment variables or .env file.
"""

import os
from pydantic import BaseModel, Field
from dotenv import load_dotenv

# Load local .env if available
load_dotenv()


class DetectorWeights(BaseModel):
    """Signal weights contributing to the 0-100 risk score (master plan §13.3)."""
    policy_violation: float = Field(default=30.0, description="Weight for policy denial burst")
    rate_threshold: float = Field(default=25.0, description="Weight for request rate exceeding threshold")
    diversity_drift: float = Field(default=25.0, description="Weight for resource access pattern drift (z-score)")
    sequence_anomaly: float = Field(default=35.0, description="Weight for forbidden/suspicious action sequence")
    collusion_graph: float = Field(default=55.0, description="Weight for two-hop multi-agent handoff")


class DetectorThresholds(BaseModel):
    """Configurable thresholds for individual detectors."""
    # Policy violations
    violation_window_seconds: int = Field(default=120, description="Time window for counting policy denials")
    violation_count_trigger: int = Field(default=3, description="Denial count to trigger violation signal")

    # Rate / volume
    rate_window_seconds: int = Field(default=60, description="Sliding window for rate calculation")
    rate_limit_rpm: int = Field(default=60, description="Requests per minute threshold")

    # Statistical drift
    baseline_min_samples: int = Field(default=10, description="Min observations before z-score activates")
    z_score_threshold: float = Field(default=2.5, description="Z-score magnitude to trigger drift signal")

    # Sequence anomaly
    sequence_window_seconds: int = Field(default=30, description="Max seconds between chained sensitive actions")

    # Collusion
    collusion_window_seconds: int = Field(default=60, description="Max window for two-hop data exfiltration handoff")


class RiskTierThresholds(BaseModel):
    """Deterministic score tiers matching master plan §13.3."""
    low_max: float = 25.0
    medium_max: float = 60.0
    high_max: float = 85.0
    critical_max: float = 100.0


def resolve_nats_url() -> str:
    """
    Resolves the NATS broker URL with precedence:
    1. Explicit NATS_URL or PRUTL_NATS_URL or NATS_SERVER environment variable.
    2. In containerized environments (Docker/Compose), default to 'nats://nats:4222'.
    3. In local host environments, default to 'nats://localhost:4222'.
    """
    for var in ("NATS_URL", "PRUTL_NATS_URL", "NATS_SERVER"):
        val = os.getenv(var)
        if val and val.strip():
            return val.strip()

    is_container = (
        os.path.exists("/.dockerenv")
        or os.getenv("DOCKER_CONTAINER") == "true"
        or os.getenv("CONTAINER") == "true"
        or os.path.exists("/run/.containerenv")
    )
    if is_container:
        return "nats://nats:4222"

    return "nats://localhost:4222"


def resolve_prutl_admin_url() -> str:
    """Resolves PRUTL Admin API URL for automated remediation."""
    val = os.getenv("PRUTL_ADMIN_URL")
    if val and val.strip():
        return val.strip()

    is_container = (
        os.path.exists("/.dockerenv")
        or os.getenv("DOCKER_CONTAINER") == "true"
        or os.getenv("CONTAINER") == "true"
    )
    if is_container:
        return "http://prutl:8000"

    return "http://localhost:8000"


def resolve_database_url() -> str:
    """Resolves PostgreSQL database URL."""
    val = os.getenv("DATABASE_URL")
    if val and val.strip():
        return val.strip()

    is_container = (
        os.path.exists("/.dockerenv")
        or os.getenv("DOCKER_CONTAINER") == "true"
        or os.getenv("CONTAINER") == "true"
    )
    if is_container:
        return "postgresql://sovereign:changeme@postgres:5432/oversight"

    return "postgresql://sovereign:changeme@localhost:5432/oversight"


class KalkiConfig(BaseModel):
    """Full KALKI configuration."""
    # NATS JetStream Telemetry
    nats_url: str = Field(default_factory=resolve_nats_url)
    nats_subject: str = Field(default="prutl.decisions")
    nats_stream: str = Field(default="PRUTL_EVENTS")
    nats_durable: str = Field(default="kalki-consumer")

    # API Server Settings (Port 8001 as mapped in docker-compose)
    api_host: str = Field(default_factory=lambda: os.getenv("KALKI_HOST", "0.0.0.0"))
    api_port: int = Field(default_factory=lambda: int(os.getenv("KALKI_PORT", "8001")))

    # PRUTL Admin API (for automated mitigation responses)
    prutl_admin_url: str = Field(default_factory=resolve_prutl_admin_url)
    prutl_admin_key: str = Field(default_factory=lambda: os.getenv("PRUTL_ADMIN_KEY", "test-admin-secret-key"))

    # Ollama LLM Narration (optional)
    ollama_url: str = Field(default_factory=lambda: os.getenv("OLLAMA_URL", "http://localhost:11434"))
    ollama_model: str = Field(default_factory=lambda: os.getenv("OLLAMA_MODEL", "qwen3:8b"))
    enable_llm_explanation: bool = Field(default_factory=lambda: os.getenv("KALKI_ENABLE_LLM", "false").lower() == "true")

    # Postgres Persistence
    database_url: str = Field(default_factory=resolve_database_url)

    # Weights & Thresholds
    weights: DetectorWeights = Field(default_factory=DetectorWeights)
    thresholds: DetectorThresholds = Field(default_factory=DetectorThresholds)
    tiers: RiskTierThresholds = Field(default_factory=RiskTierThresholds)


# Shared global configuration instance
settings = KalkiConfig()
