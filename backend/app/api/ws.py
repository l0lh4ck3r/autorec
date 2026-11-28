from __future__ import annotations

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from app.security import authorized, origin_allowed
from app.ws_manager import ws_manager

router = APIRouter()


@router.websocket("/ws/scans/{scan_id}")
async def scan_progress(websocket: WebSocket, scan_id: int):
    # Browsers always send Origin on WebSockets, and CORS doesn't apply to them.
    if not origin_allowed(websocket.headers.get("origin")) or not authorized(websocket.headers, websocket.cookies):
        await websocket.close(code=1008)
        return
    await ws_manager.connect(scan_id, websocket)
    try:
        while True:
            # Client doesn't need to send anything; keep the connection
            # open and just drain whatever it sends (e.g. pings).
            await websocket.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        ws_manager.disconnect(scan_id, websocket)
