"""In-process event bus (M09 → M12/M16).

Detectors publish; the API layer subscribes and fans out to WebSocket/SSE clients.
Deliberately not Redis pub/sub: the appliance is single-process, and a local bus
keeps the laptop dev path free of external services.
"""

from __future__ import annotations

import logging
import threading
from collections import defaultdict
from collections.abc import Callable
from typing import Any

log = logging.getLogger(__name__)

Handler = Callable[[str, dict[str, Any]], None]


class EventBus:
    """Synchronous, thread-safe fan-out with per-subscriber failure isolation."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._subs: dict[str, list[Handler]] = defaultdict(list)
        self._history: list[tuple[str, dict[str, Any]]] = []
        self._history_limit = 200

    def subscribe(self, event: str, handler: Handler) -> Callable[[], None]:
        with self._lock:
            self._subs[event].append(handler)
        return lambda: self.unsubscribe(event, handler)

    def unsubscribe(self, event: str, handler: Handler) -> None:
        with self._lock:
            if handler in self._subs.get(event, []):
                self._subs[event].remove(handler)

    def publish(self, event: str, payload: dict[str, Any]) -> None:
        with self._lock:
            handlers = list(self._subs.get(event, []))
            handlers += list(self._subs.get("*", []))
            self._history.append((event, payload))
            if len(self._history) > self._history_limit:
                del self._history[: len(self._history) - self._history_limit]
        for handler in handlers:
            try:
                handler(event, payload)
            except Exception:  # noqa: BLE001 - one bad subscriber must not stop the others
                log.exception("event handler failed for %s", event)

    def recent(self, event: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            items = [h for h in self._history if event is None or h[0] == event]
        return [{"event": e, "payload": p} for e, p in items[-limit:]]

    def clear(self) -> None:
        with self._lock:
            self._subs.clear()
            self._history.clear()


# Socket.IO / SSE event names — the wire contract the frontend codes against.
EV_ALERT_NEW = "alert.new"
EV_ALERT_TRANSLATED = "alert.translated"
EV_ALERT_UPDATED = "alert.updated"
EV_ALERT_SUMMARY = "alert.summary"  # the severity counts, at most once per tick
EV_METRICS_TICK = "metrics.tick"
EV_DEVICE_UPDATED = "device.updated"
EV_SYSTEM = "system.status"
EV_REMEDIATION = "remediation.updated"
EV_SESSION = "session.changed"  # internal: a mode was chosen or a session ended
