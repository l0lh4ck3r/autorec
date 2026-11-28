"""Tracks WebSocket clients per scan_id and broadcasts engine events to them."""
from __future__ import annotations

import asyncio
from collections import defaultdict

from fastapi import WebSocket


# A stalled browser tab can block send_json forever; every scan event waits on
# broadcast, so one stuck client used to stall the whole scan.
SEND_TIMEOUT = 2


class WSManager:
    def __init__(self):
        self._clients: dict[int, set[WebSocket]] = defaultdict(set)

    async def connect(self, scan_id: int, ws: WebSocket):
        await ws.accept()
        self._clients[scan_id].add(ws)

    def disconnect(self, scan_id: int, ws: WebSocket):
        clients = self._clients.get(scan_id)
        if clients is not None:
            clients.discard(ws)
            if not clients:
                del self._clients[scan_id]

    async def broadcast(self, scan_id: int, message: dict):
        # Copy: a client connecting during the awaits below would otherwise raise
        # "Set changed size during iteration" and drop the event for everyone.
        for ws in list(self._clients.get(scan_id, ())):
            try:
                await asyncio.wait_for(ws.send_json(message), SEND_TIMEOUT)
            except Exception:  # noqa: BLE001 - dead or stuck client; drop it, never block the scan
                self.disconnect(scan_id, ws)


ws_manager = WSManager()
