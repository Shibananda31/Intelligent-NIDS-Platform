import asyncio
from typing import Any, Dict, Optional, Set
from fastapi import WebSocket


class WebSocketManager:
    """Manages real-time WebSocket clients for live telemetry and alert notifications."""

    def __init__(self) -> None:
        self.active_connections: Set[WebSocket] = set()
        self._loop: Optional[asyncio.AbstractEventLoop] = None

    def set_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self.active_connections.add(websocket)

    def disconnect(self, websocket: WebSocket) -> None:
        self.active_connections.discard(websocket)

    async def broadcast_async(self, payload: Dict[str, Any]) -> None:
        if not self.active_connections:
            return
        dead: list[WebSocket] = []
        for ws in list(self.active_connections):
            try:
                await ws.send_json(payload)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.active_connections.discard(ws)

    def broadcast_threadsafe(self, payload: Dict[str, Any]) -> None:
        if self._loop and self._loop.is_running() and self.active_connections:
            try:
                asyncio.run_coroutine_threadsafe(self.broadcast_async(payload), self._loop)
            except Exception:
                pass


ws_manager = WebSocketManager()
