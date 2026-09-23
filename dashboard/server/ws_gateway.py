"""
Sovereign SOC WebSocket Streaming Gateway (issue BUG-FE-01 / Parameter 7).

Connects to NATS JetStream and reactively broadcasts authorization telemetry
and KALKI anomaly alerts to connected SOC operations consoles.
"""

import asyncio
import json
import logging
import os
from typing import Set
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
import nats
from nats.aio.client import Client as NATSClient

logger = logging.getLogger("soc.gateway")
logging.basicConfig(level=logging.INFO)

app = FastAPI(
    title="Sovereign SOC Streaming Gateway",
    description="Real-time WebSocket event streaming server for Multi-Agent Oversight SOC consoles.",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class ConnectionManager:
    """Manages active WebSocket connections from SOC dashboard clients."""

    def __init__(self):
        self.active_connections: Set[WebSocket] = set()
        self._lock = asyncio.Lock()

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        async with self._lock:
            self.active_connections.add(websocket)
        logger.info("Client connected. Total active connections: %d", len(self.active_connections))

    async def disconnect(self, websocket: WebSocket):
        async with self._lock:
            self.active_connections.discard(websocket)
        logger.info("Client disconnected. Total active connections: %d", len(self.active_connections))

    async def broadcast(self, message: dict):
        """Broadcasts JSON payload to all connected clients."""
        payload = json.dumps(message)
        dead_connections = set()

        async with self._lock:
            connections = list(self.active_connections)

        for connection in connections:
            try:
                await connection.send_text(payload)
            except Exception:
                dead_connections.add(connection)

        if dead_connections:
            async with self._lock:
                self.active_connections.difference_update(dead_connections)


manager = ConnectionManager()
_nats_client: NATSClient | None = None
_listener_task: asyncio.Task | None = None


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "soc-ws-gateway",
        "active_clients": len(manager.active_connections),
    }


@app.websocket("/ws/telemetry")
async def websocket_telemetry_endpoint(websocket: WebSocket):
    """
    Bidirectional WebSocket endpoint for SOC operators.
    Streams live decisions, anomaly signals, and mitigation updates.
    """
    await manager.connect(websocket)
    try:
        while True:
            # Client keepalive ping
            data = await websocket.receive_text()
            if data == "ping":
                await websocket.send_text(json.dumps({"type": "PONG"}))
    except WebSocketDisconnect:
        await manager.disconnect(websocket)
    except Exception as exc:
        logger.warning("WebSocket client connection error: %s", exc)
        await manager.disconnect(websocket)


async def start_nats_listener():
    """Subscribes to NATS JetStream and broadcasts events to all active WebSockets."""
    global _nats_client
    nats_url = os.getenv("NATS_URL", "nats://nats:4222")

    while True:
        try:
            logger.info("Connecting to NATS at %s ...", nats_url)
            _nats_client = await nats.connect(nats_url)
            js = _nats_client.jetstream()
            sub = await js.subscribe("prutl.decisions")
            logger.info("Subscribed to 'prutl.decisions'. Streaming to WebSockets.")

            async for msg in sub.messages:
                try:
                    payload = json.loads(msg.data.decode("utf-8"))
                    await manager.broadcast({
                        "type": "TELEMETRY_EVENT",
                        "data": payload,
                    })
                    await msg.ack()
                except Exception as proc_err:
                    logger.error("Error processing NATS message: %s", proc_err)

        except asyncio.CancelledError:
            break
        except Exception as conn_err:
            logger.warning("NATS connection failed (%s); retrying in 5 seconds...", conn_err)
            await asyncio.sleep(5)


@app.on_event("startup")
async def on_startup():
    global _listener_task
    _listener_task = asyncio.create_task(start_nats_listener())


@app.on_event("shutdown")
async def on_shutdown():
    global _listener_task, _nats_client
    if _listener_task:
        _listener_task.cancel()
    if _nats_client and not _nats_client.is_closed:
        await _nats_client.close()
