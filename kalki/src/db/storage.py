"""
Storage module for KALKI alerts and baseline snapshots (master plan §13.1, §13.4).

Supports persistent storage in PostgreSQL, with an automatic in-memory fallback
so the service functions seamlessly in local test environments without live DB infra.
"""

from datetime import datetime, timezone
import json
import logging
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4
from pydantic import BaseModel, Field

from src.config import settings
from src.scoring.engine import RiskAssessment

logger = logging.getLogger("kalki.storage")


class AlertRecord(BaseModel):
    """Structured security incident alert surfaced to operators and dashboard."""
    alert_id: UUID = Field(default_factory=uuid4)
    agent_id: UUID
    risk_tier: str
    risk_score: float
    summary: str
    details: Dict[str, Any]
    status: str = Field(default="open")
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class StorageRepository:
    """Manages alert and snapshot persistence."""

    def __init__(self, db_url: Optional[str] = None) -> None:
        self.db_url = db_url or settings.database_url
        self._in_memory_alerts: List[AlertRecord] = []
        self._in_memory_snapshots: Dict[str, Dict[str, Any]] = {}
        self._pg_available: Optional[bool] = None

    def _check_postgres(self) -> bool:
        if self._pg_available is not None:
            return self._pg_available
        try:
            import psycopg
            with psycopg.connect(self.db_url, connect_timeout=2) as conn:
                with conn.cursor() as cur:
                    cur.execute("""
                        CREATE TABLE IF NOT EXISTS kalki_alerts (
                            alert_id UUID PRIMARY KEY,
                            agent_id UUID NOT NULL,
                            risk_tier VARCHAR(20) NOT NULL,
                            risk_score FLOAT NOT NULL,
                            summary TEXT NOT NULL,
                            details JSONB NOT NULL,
                            status VARCHAR(20) NOT NULL,
                            created_at TIMESTAMPTZ NOT NULL
                        );
                    """)
                    conn.commit()
            self._pg_available = True
            logger.info("Connected to PostgreSQL for KALKI alert storage.")
        except Exception as exc:
            logger.warning("Postgres unavailable (%s); using in-memory alert store", exc)
            self._pg_available = False
        return self._pg_available

    async def save_alert(
        self,
        agent_id: UUID,
        assessment: RiskAssessment,
        summary: Optional[str] = None,
    ) -> AlertRecord:
        """Stores a new alert record for human operator investigation."""
        breakdown = [
            c.model_dump()
            for c in assessment.contributions
            if c.triggered and c.contribution > 0
        ]
        alert = AlertRecord(
            agent_id=agent_id,
            risk_tier=assessment.tier.value,
            risk_score=assessment.total_score,
            summary=summary or assessment.primary_reason,
            details={"breakdown": breakdown, "fired_count": assessment.fired_signals_count},
        )

        if self._check_postgres():
            try:
                import psycopg
                with psycopg.connect(self.db_url) as conn:
                    with conn.cursor() as cur:
                        cur.execute(
                            """
                            INSERT INTO kalki_alerts (alert_id, agent_id, risk_tier, risk_score, summary, details, status, created_at)
                            VALUES (%s, %s, %s, %s, %s, %s, %s, %s);
                            """,
                            (
                                str(alert.alert_id),
                                str(alert.agent_id),
                                alert.risk_tier,
                                alert.risk_score,
                                alert.summary,
                                json.dumps(alert.details),
                                alert.status,
                                alert.created_at,
                            ),
                        )
                        conn.commit()
            except Exception as exc:
                logger.error("Failed to write alert to Postgres: %s", exc)
                self._in_memory_alerts.append(alert)
        else:
            self._in_memory_alerts.append(alert)

        return alert

    def get_alerts(self, limit: int = 50) -> List[AlertRecord]:
        """Retrieves latest alerts."""
        if self._check_postgres():
            try:
                import psycopg
                with psycopg.connect(self.db_url) as conn:
                    with conn.cursor() as cur:
                        cur.execute(
                            "SELECT alert_id, agent_id, risk_tier, risk_score, summary, details, status, created_at "
                            "FROM kalki_alerts ORDER BY created_at DESC LIMIT %s;",
                            (limit,),
                        )
                        rows = cur.fetchall()
                        return [
                            AlertRecord(
                                alert_id=UUID(r[0]),
                                agent_id=UUID(r[1]),
                                risk_tier=r[2],
                                risk_score=r[3],
                                summary=r[4],
                                details=r[5] if isinstance(r[5], dict) else json.loads(r[5]),
                                status=r[6],
                                created_at=r[7],
                            )
                            for r in rows
                        ]
            except Exception as exc:
                logger.error("Failed to fetch alerts from Postgres: %s", exc)
        return list(reversed(self._in_memory_alerts[-limit:]))
