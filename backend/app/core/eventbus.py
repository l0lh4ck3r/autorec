"""
Lightweight async pub/sub used to push live progress to the dashboard
over WebSocket while a scan is running, and to persist a full event log.
"""
from __future__ import annotations

import logging
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Callable, Awaitable


log = logging.getLogger("autorec.eventbus")


class EventBus:
    def __init__(self, keep_history: bool = True):
        self._subscribers: dict[str, list[Callable[[dict], Awaitable[None]]]] = defaultdict(list)
        self.events: list[dict] = []
        self.keep_history = keep_history

    def subscribe(self, event: str, callback: Callable[[dict], Awaitable[None]]):
        self._subscribers[event].append(callback)

    def unsubscribe(self, event: str, callback):
        if callback in self._subscribers[event]:
            self._subscribers[event].remove(callback)

    async def publish(self, event: str, payload: dict[str, Any]):
        record = {
            "event": event,
            "payload": payload,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        if self.keep_history:
            self.events.append(record)

        # Fan out to exact-event subscribers and wildcard ("*") subscribers,
        # isolating failures so one bad subscriber can't break the scan.
        for callback in (*self._subscribers.get(event, []), *self._subscribers.get("*", [])):
            try:
                await callback(record)
            except Exception:  # noqa: BLE001 - one bad subscriber must not break the scan
                log.exception("event subscriber failed for %s", event)
