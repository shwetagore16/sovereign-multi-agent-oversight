"""
NATS JetStream consumer for KALKI (issue #20, master plan §13.1).

Subscribes to `prutl.decisions` topic, parses incoming JSON into ActionEvent,
and feeds them into the TelemetryPipeline.
"""

import asyncio
import json
import logging
from typing import Optional
import nats
from nats.aio.client import Client as NATSClient
from nats.js.client import JetStreamContext

from shared.schemas.event import ActionEvent
from src.config import settings
from src.consumer.pipeline import TelemetryPipeline

logger = logging.getLogger("kalki.consumer")


class JetStreamConsumer:
    """Consumes telemetry decisions from NATS JetStream."""

    def __init__(
        self,
        pipeline: Optional[TelemetryPipeline] = None,
        nats_url: Optional[str] = None,
        subject: Optional[str] = None,
        durable: Optional[str] = None,
    ) -> None:
        self.pipeline = pipeline or TelemetryPipeline()
        self.nats_url = nats_url or settings.nats_url
        self.subject = subject or settings.nats_subject
        self.durable = durable or settings.nats_durable
        self._nc: Optional[NATSClient] = None
        self._js: Optional[JetStreamContext] = None
        self._sub = None
        self._running = False

    async def connect(self) -> None:
        """Establishes connection to NATS broker."""
        logger.info("Connecting to NATS at %s ...", self.nats_url)
        self._nc = await nats.connect(self.nats_url)
        self._js = self._nc.jetstream()
        logger.info("Connected to NATS JetStream successfully.")

    async def _message_handler(self, msg) -> None:
        """Handles a single incoming JetStream message."""
        try:
            raw_payload = json.loads(msg.data.decode("utf-8"))
            event = ActionEvent.model_validate(raw_payload)
            await self.pipeline.process_event(event)
            await msg.ack()
        except Exception as exc:
            logger.error("Error processing telemetry event from NATS: %s", exc)
            # Negative acknowledge so NATS can redeliver if appropriate
            try:
                await msg.nak()
            except Exception:
                pass

    async def start(self) -> None:
        """Starts subscribing and listening for telemetry events."""
        if not self._nc:
            await self.connect()

        self._running = True
        logger.info(
            "Subscribing to subject '%s' (durable: '%s') ...",
            self.subject,
            self.durable,
        )

        try:
            # Subscribe to the decisions stream
            self._sub = await self._js.subscribe(
                self.subject,
                durable=self.durable,
                cb=self._message_handler,
            )
            logger.info("KALKI JetStream consumer is active and listening.")
            
            while self._running:
                await asyncio.sleep(1)
        except asyncio.CancelledError:
            logger.info("Consumer loop cancelled.")
        finally:
            await self.stop()

    async def stop(self) -> None:
        """Gracefully disconnects and stops the consumer."""
        self._running = False
        if self._sub:
            try:
                await self._sub.unsubscribe()
            except Exception:
                pass
            self._sub = None

        if self._nc and not self._nc.is_closed:
            try:
                await self._nc.drain()
                await self._nc.close()
            except Exception:
                pass
            self._nc = None
        logger.info("KALKI JetStream consumer stopped.")
