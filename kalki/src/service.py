"""
KALKI main service entrypoint (master plan §13, issues #20-#26).

Initializes all KALKI subsystems and starts the JetStream consumer loop.
"""

import asyncio
import logging
import signal
import sys

from src.baseline.tracker import BaselineTracker
from src.baseline.graph import CommunicationGraph
from src.consumer.pipeline import TelemetryPipeline
from src.consumer.jetstream import JetStreamConsumer
from src.db.storage import StorageRepository
from src.scoring.engine import RiskScoringEngine
from src.scoring.explain import ExplainabilityEngine
from src.response.engine import ResponseEngine
from src.response.prutl_client import PrutlAdminClient
from src.config import settings

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("kalki.service")


async def main() -> None:
    logger.info("Initializing KALKI Sovereign Oversight Service...")
    logger.info("Configuration: NATS=%s, PRUTL_ADMIN=%s", settings.nats_url, settings.prutl_admin_url)

    # Initialize components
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

    consumer = JetStreamConsumer(pipeline=pipeline)

    loop = asyncio.get_running_loop()
    stop_event = asyncio.Event()

    def _shutdown():
        logger.info("Shutdown signal received.")
        stop_event.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, _shutdown)
        except NotImplementedError:
            # Signal handling on Windows
            pass

    consumer_task = asyncio.create_task(consumer.start())

    try:
        await stop_event.wait()
    finally:
        logger.info("Shutting down KALKI consumer...")
        await consumer.stop()
        consumer_task.cancel()
        try:
            await consumer_task
        except asyncio.CancelledError:
            pass
        logger.info("KALKI Service terminated cleanly.")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        logger.info("Exiting on KeyboardInterrupt.")
        sys.exit(0)
