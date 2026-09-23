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
        max_deliver: int = 5,
    ) -> None:
        self.pipeline = pipeline or TelemetryPipeline()
        self.nats_url = nats_url or settings.nats_url
        self.subject = subject or settings.nats_subject
        self.durable = durable or settings.nats_durable
        self.max_deliver = max_deliver
        self._nc: Optional[NATSClient] = None
        self._js: Optional[JetStreamContext] = None
        self._sub = None
        self._running = False
        self.is_connected: bool = False
        self.connection_error: Optional[str] = None

    async def _error_cb(self, exc: Exception) -> None:
        logger.error("NATS client error: %s", exc)

    async def _disconnected_cb(self) -> None:
        self.is_connected = False
        logger.warning("Disconnected from NATS broker at %s", self.nats_url)

    async def _reconnected_cb(self) -> None:
        self.is_connected = True
        self.connection_error = None
        logger.info("Successfully reconnected to NATS broker at %s", self.nats_url)

    async def _closed_cb(self) -> None:
        self.is_connected = False
        logger.info("NATS connection closed.")

    async def connect(self, max_retries: int = 15, retry_delay: float = 2.0) -> bool:
        """Establishes connection to NATS broker with retry backoff."""
        logger.info("Connecting to NATS at %s (max %d retries) ...", self.nats_url, max_retries)
        for attempt in range(1, max_retries + 1):
            try:
                self._nc = await nats.connect(
                    self.nats_url,
                    reconnect_time_wait=2,
                    max_reconnect_attempts=-1,
                    connect_timeout=5,
                    error_cb=self._error_cb,
                    disconnected_cb=self._disconnected_cb,
                    reconnected_cb=self._reconnected_cb,
                    closed_cb=self._closed_cb,
                )
                self._js = self._nc.jetstream()
                self.is_connected = True
                self.connection_error = None
                logger.info("Connected to NATS JetStream successfully at %s", self.nats_url)
                return True
            except Exception as exc:
                self.is_connected = False
                self.connection_error = str(exc)
                logger.warning(
                    "NATS connection attempt %d/%d failed (%s): %s. Retrying in %.1fs...",
                    attempt, max_retries, self.nats_url, exc, retry_delay
                )
                if attempt < max_retries:
                    await asyncio.sleep(retry_delay)
                else:
                    logger.error("Unable to connect to NATS after %d attempts: %s", max_retries, exc)
        return False

    async def _message_handler(self, msg) -> None:
        """Handles a single incoming JetStream message with DLQ routing and backoff."""
        try:
            raw_payload = json.loads(msg.data.decode("utf-8"))
            event = ActionEvent.model_validate(raw_payload)
            await self.pipeline.process_event(event)
            await msg.ack()
        except Exception as exc:
            num_delivered = getattr(getattr(msg, "metadata", None), "num_delivered", 1)
            logger.error("Error processing telemetry event from NATS (attempt %s): %s", num_delivered, exc)
            if num_delivered >= self.max_deliver:
                # Route poison pill to DLQ subject and ACK original message to unblock stream
                try:
                    dlq_subject = f"{self.subject}.dlq"
                    if self._js:
                        await self._js.publish(dlq_subject, msg.data)
                    await msg.ack()
                    logger.critical(
                        "Event routed to DLQ '%s' after %s failed delivery attempts: %s",
                        dlq_subject,
                        num_delivered,
                        exc,
                    )
                except Exception as dlq_err:
                    logger.error("Failed to publish event to DLQ: %s", dlq_err)
            else:
                # Negative acknowledge with exponential backoff delay to prevent tight-loop CPU burn
                delay = min(60, 2 ** num_delivered)
                try:
                    await msg.nak(delay=delay)
                except TypeError:
                    await msg.nak()
                except Exception:
                    pass

    async def start(self) -> None:
        """Starts subscribing and listening for telemetry events."""
        self._running = True

        while self._running:
            if not self.is_connected or not self._nc or self._nc.is_closed:
                connected = await self.connect(max_retries=5, retry_delay=2.0)
                if not connected:
                    logger.warning("NATS not yet available at %s, will retry in 5s...", self.nats_url)
                    await asyncio.sleep(5)
                    continue

            try:
                try:
                    await self._js.add_stream(name="PRUTL_DECISIONS", subjects=[self.subject])
                except Exception as stream_err:
                    logger.debug("Stream creation notice (may already exist): %s", stream_err)

                logger.info(
                    "Subscribing to subject '%s' (durable: '%s') ...",
                    self.subject,
                    self.durable,
                )
                self._sub = await self._js.subscribe(
                    self.subject,
                    durable=self.durable,
                    cb=self._message_handler,
                )
                logger.info("KALKI JetStream consumer is active and listening on %s.", self.subject)
                
                while self._running and self.is_connected and not self._nc.is_closed:
                    await asyncio.sleep(1)
            except asyncio.CancelledError:
                logger.info("Consumer loop cancelled.")
                break
            except Exception as exc:
                logger.error("Error in JetStream consumer loop: %s. Re-establishing subscription in 5s...", exc)
                await asyncio.sleep(5)
            finally:
                if not self._running:
                    await self.stop()

    async def stop(self) -> None:
        """Gracefully disconnects and stops the consumer."""
        self._running = False
        self.is_connected = False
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
