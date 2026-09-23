"""
KALKI main service entrypoint (master plan §13, issues #20-#26).

Provides:
1. REST API & Health Probes (Port 8001):
   - GET /health: Liveness and NATS connection status probe for Docker Compose / K8s.
   - GET /metrics: Prometheus metrics endpoint (matching dashboard/prometheus/prometheus.yml).
   - GET /stats: Live behavioral telemetry, graph node counts, and anomaly metrics.
   - POST /evaluate: Direct evaluation endpoint for ActionEvent telemetry.
2. NATS JetStream Consumer:
   - Concurrently subscribes to `prutl.decisions` topic.
   - Streams events through TelemetryPipeline with automated mitigation response.
"""

import asyncio
from contextlib import asynccontextmanager
import logging
import os
from pathlib import Path
import sys
from typing import Any, Dict

# Ensure repository root and kalki directory are in sys.path
_current_dir = Path(__file__).resolve().parent
_kalki_dir = _current_dir.parent
_repo_root = _kalki_dir.parent

for p in [str(_repo_root), str(_kalki_dir), str(_current_dir), str(_repo_root / "shared")]:
    if p not in sys.path:
        sys.path.insert(0, p)

from fastapi import FastAPI, HTTPException, Response, status
from pydantic import BaseModel

try:
    from src.config import settings
    from src.baseline.tracker import BaselineTracker
    from src.baseline.graph import CommunicationGraph
    from src.consumer.pipeline import TelemetryPipeline
    from src.consumer.jetstream import JetStreamConsumer
    from src.db.storage import StorageRepository
    from src.scoring.engine import RiskScoringEngine
    from src.scoring.explain import ExplainabilityEngine
    from src.response.engine import ResponseEngine
    from src.response.prutl_client import PrutlAdminClient
    from shared.schemas.event import ActionEvent
except ImportError:
    from kalki.src.config import settings
    from kalki.src.baseline.tracker import BaselineTracker
    from kalki.src.baseline.graph import CommunicationGraph
    from kalki.src.consumer.pipeline import TelemetryPipeline
    from kalki.src.consumer.jetstream import JetStreamConsumer
    from kalki.src.db.storage import StorageRepository
    from kalki.src.scoring.engine import RiskScoringEngine
    from kalki.src.scoring.explain import ExplainabilityEngine
    from kalki.src.response.engine import ResponseEngine
    from kalki.src.response.prutl_client import PrutlAdminClient
    from shared.schemas.event import ActionEvent

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("kalki.service")

# Global subsystem singletons
storage = StorageRepository()
tracker = BaselineTracker()
graph = CommunicationGraph()
admin_client = PrutlAdminClient()
response_engine = ResponseEngine(admin_client=admin_client)
scoring_engine = RiskScoringEngine()
explain_engine = ExplainabilityEngine()

pipeline = TelemetryPipeline(
    tracker=tracker,
    graph=graph,
    scoring_engine=scoring_engine,
    explain_engine=explain_engine,
    response_engine=response_engine,
)

consumer = JetStreamConsumer(
    pipeline=pipeline,
    nats_url=settings.nats_url,
    subject=settings.nats_subject,
    durable=settings.nats_durable,
)

_consumer_task: asyncio.Task | None = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Manages KALKI background workers alongside the HTTP server."""
    global _consumer_task
    logger.info("Initializing KALKI Sovereign Oversight Service...")
    logger.info(
        "Configuration: NATS=%s, PRUTL_ADMIN=%s, API_PORT=%d",
        settings.nats_url,
        settings.prutl_admin_url,
        settings.api_port,
    )

    # Start JetStream consumer as a background worker
    _consumer_task = asyncio.create_task(consumer.start())

    yield

    logger.info("Shutting down KALKI background services...")
    await consumer.stop()
    if _consumer_task:
        _consumer_task.cancel()
        try:
            await _consumer_task
        except asyncio.CancelledError:
            pass
    logger.info("KALKI Service terminated cleanly.")


app = FastAPI(
    title="KALKI Risk & Behavioral Anomaly Engine",
    description="Real-time multi-agent behavioral anomaly detection, statistical drift scoring, and collusion graph analysis.",
    version="0.1.0",
    lifespan=lifespan,
)


@app.get("/", tags=["General"])
def root() -> Dict[str, Any]:
    """Root metadata endpoint."""
    return {
        "service": "kalki",
        "name": "KALKI Risk & Behavioral Anomaly Engine",
        "version": "0.1.0",
        "status": "running",
        "docs": "/docs",
    }


@app.get("/health", tags=["Monitoring"])
def health_check() -> Dict[str, Any]:
    """
    Liveness and readiness probe for Docker Compose, K8s, and orchestrators.
    Returns HTTP 200 OK with live telemetry pipeline and NATS broker status.
    """
    return {
        "status": "ok",
        "service": "kalki",
        "version": "0.1.0",
        "nats": {
            "url": settings.nats_url,
            "connected": consumer.is_connected,
            "subject": settings.nats_subject,
            "last_error": consumer.connection_error,
        },
        "pipeline": {
            "status": "active",
            "events_processed": pipeline.processed_count,
            "anomalies_detected": pipeline.anomaly_count,
        },
    }


@app.get("/metrics", tags=["Monitoring"])
def metrics() -> Response:
    """
    Prometheus exposition metrics endpoint.
    Scraped by Prometheus on port 8001 as configured in dashboard/prometheus/prometheus.yml.
    """
    nats_val = 1 if consumer.is_connected else 0
    lines = [
        "# HELP kalki_events_processed_total Total telemetry events processed by KALKI",
        "# TYPE kalki_events_processed_total counter",
        f"kalki_events_processed_total {pipeline.processed_count}",
        "# HELP kalki_anomalies_detected_total Total anomaly signals detected",
        "# TYPE kalki_anomalies_detected_total counter",
        f"kalki_anomalies_detected_total {pipeline.anomaly_count}",
        "# HELP kalki_nats_connected Live connection status to NATS broker (1=connected, 0=disconnected)",
        "# TYPE kalki_nats_connected gauge",
        f"kalki_nats_connected {nats_val}",
        "# HELP kalki_service_up KALKI service liveness indicator",
        "# TYPE kalki_service_up gauge",
        "kalki_service_up 1",
    ]
    content = "\n".join(lines) + "\n"
    return Response(content=content, media_type="text/plain; version=0.0.4; charset=utf-8")


@app.get("/stats", tags=["Telemetry"])
def get_stats() -> Dict[str, Any]:
    """Returns active runtime telemetry, baseline sizes, and graph topology."""
    return {
        "events_processed": pipeline.processed_count,
        "anomalies_detected": pipeline.anomaly_count,
        "active_baselines": len(pipeline.tracker.baselines),
        "graph_nodes": pipeline.graph.graph.number_of_nodes(),
        "graph_edges": pipeline.graph.graph.number_of_edges(),
        "nats_url": settings.nats_url,
        "nats_connected": consumer.is_connected,
    }


@app.post("/evaluate", tags=["Telemetry"])
async def evaluate_event(event: ActionEvent) -> Dict[str, Any]:
    """
    Directly evaluates an ActionEvent through KALKI pipeline over HTTP.
    Useful for testing, synthetic event injection, and evaluation pipelines.
    """
    try:
        res = await pipeline.process_event(event)
        return {
            "status": "evaluated",
            "agent_id": str(event.agent_id),
            "score": res.assessment.total_score,
            "tier": res.assessment.tier.value,
            "fired_signals": res.assessment.fired_signals_count,
            "explanation": res.explanation,
            "response": res.response.action_type.value if res.response else None,
        }
    except Exception as exc:
        logger.error("Error evaluating event via HTTP: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Evaluation failed: {exc}",
        )


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        app,
        host=settings.api_host,
        port=settings.api_port,
        log_level="info",
    )
