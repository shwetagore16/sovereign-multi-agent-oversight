"""
Tests for KALKI FastAPI Service, Health Probes, and Prometheus Metrics (issue #20-#26).
"""

from datetime import datetime, timezone
from uuid import uuid4
import pytest
from fastapi.testclient import TestClient

from shared.schemas.event import ActionEvent, Decision
from src.service import app


@pytest.fixture
def client():
    return TestClient(app)


def test_root_endpoint(client):
    response = client.get("/")
    assert response.status_code == 200
    data = response.json()
    assert data["service"] == "kalki"
    assert data["status"] == "running"


def test_health_check_endpoint(client):
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert data["service"] == "kalki"
    assert "nats" in data
    assert "url" in data["nats"]
    assert "pipeline" in data
    assert data["pipeline"]["status"] == "active"


def test_metrics_endpoint(client):
    response = client.get("/metrics")
    assert response.status_code == 200
    assert "text/plain" in response.headers["content-type"]
    text = response.text
    assert "kalki_events_processed_total" in text
    assert "kalki_anomalies_detected_total" in text
    assert "kalki_nats_connected" in text
    assert "kalki_service_up 1" in text


def test_stats_endpoint(client):
    response = client.get("/stats")
    assert response.status_code == 200
    data = response.json()
    assert "events_processed" in data
    assert "anomalies_detected" in data
    assert "graph_nodes" in data


def test_evaluate_endpoint(client):
    event = ActionEvent(
        agent_id=uuid4(),
        resource="test/resource",
        action="read",
        decision=Decision.ALLOW,
        timestamp=datetime.now(timezone.utc),
    )
    response = client.post("/evaluate", json=event.model_dump(mode="json"))
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "evaluated"
    assert data["tier"] in ["low", "medium", "high", "critical"]
    assert "score" in data
