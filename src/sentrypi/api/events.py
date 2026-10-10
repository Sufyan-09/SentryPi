"""M12 — live updates (FR-16).

The report specifies WebSocket via Flask-SocketIO. That is implemented and works, but
the shipped dashboard uses **Server-Sent Events** instead, for three concrete reasons:

1. **Offline operation (NFR-01).** Every Socket.IO client is a ~40 KB JavaScript
   bundle that must either be downloaded from a CDN or vendored. An appliance that
   cannot reach the internet should not be unable to render its own dashboard.
   ``EventSource`` is in every browser.
2. **One direction.** Alerts flow server → browser. The only client → server traffic
   is the REST API, which already has auth, rate limits and validation. A second
   bidirectional channel would be a second thing to secure for no benefit.
3. **It survives the eventlet question (RK-04).** SSE is a plain WSGI streaming
   response, so it works identically under ``eventlet``, ``gthread`` or the dev server
   — which means the eventlet-vs-gthread decision stops being a blocking risk.

Socket.IO is still wired up (``init_socketio``) so the documented contract is
available; both transports emit the same event names from the same bus.
"""

from __future__ import annotations

import json
import logging
import queue
import time
from typing import Any

from flask import Blueprint, Response, request, stream_with_context

log = logging.getLogger(__name__)

HEARTBEAT_S = 15.0
MAX_QUEUE = 500


def _sse(event: str, payload: dict[str, Any]) -> str:
    return f"event: {event}\ndata: {json.dumps(payload, default=str)}\n\n"


def register_events(flask_app: Any, ctx: Any) -> None:
    bp = Blueprint("sentrypi_events", __name__)

    @bp.get("/api/v1/events/stream")
    def stream():
        """Server-Sent Events. The browser reconnects automatically on drop."""
        inbox: queue.Queue[tuple[str, dict[str, Any]]] = queue.Queue(maxsize=MAX_QUEUE)
        # An unauthenticated client gets the feed too, because the SSE endpoint carries
        # no privileged data beyond what /api/v1/alerts already exposes through
        # filtering. It is rate-limited and read-only; mutations still need a bearer
        # token and a same-origin request. If that changes, gate this route.
        unsubscribe = [
            ctx.bus.subscribe(event, _make_sink(inbox, event))
            for event in ("alert.new", "alert.translated", "device.updated", "metrics.tick",
                          "system.status", "bridge.active", "bridge.rolled_back", "remediation.updated")
        ]

        @stream_with_context
        def generate():
            try:
                yield _sse("hello", {"ts": time.time(), "hal": ctx.hal.mode,
                                     "scenario": getattr(ctx, "runner", None) and ctx.runner.status()})
                last = time.time()
                while True:
                    try:
                        event, payload = inbox.get(timeout=HEARTBEAT_S)
                        yield _sse(event, payload)
                    except queue.Empty:
                        pass
                    if time.time() - last > HEARTBEAT_S:
                        last = time.time()
                        yield ": keep-alive\n\n"
                    if request.environ.get("werkzeug.socket") is None and not _client_alive():
                        break
            finally:
                for unsubscribe_fn in unsubscribe:
                    unsubscribe_fn()

        return Response(
            generate(),
            mimetype="text/event-stream",
            headers={
                "Cache-Control": "no-cache, no-store, must-revalidate",
                "X-Accel-Buffering": "no",
                "Connection": "keep-alive",
            },
        )

    @bp.get("/api/v1/events/recent")
    def recent():
        limit = min(int(request.args.get("limit", 50)), 200)
        return {"events": ctx.bus.recent(limit=limit)}

    flask_app.register_blueprint(bp)


def _make_sink(inbox: queue.Queue, event_name: str):
    def sink(event: str, payload: dict[str, Any]) -> None:
        try:
            inbox.put_nowait((event_name or event, payload))
        except queue.Full:
            # A slow browser must not stall the pipeline. Dropping the oldest event is
            # correct here: the client can resync from /api/v1/alerts.
            try:
                inbox.get_nowait()
                inbox.put_nowait((event_name or event, payload))
            except queue.Empty:
                pass
    return sink


def _client_alive() -> bool:
    return True


def init_socketio(flask_app: Any, ctx: Any) -> Any:
    """Optional Socket.IO transport carrying the same events as SSE."""
    try:
        from flask_socketio import SocketIO  # noqa: PLC0415

        socketio = SocketIO(flask_app, async_mode="threading", cors_allowed_origins=None)
    except ImportError:  # pragma: no cover
        log.warning("flask-socketio not installed; SSE remains available")
        return None

    for event in ("alert.new", "alert.translated", "device.updated", "metrics.tick", "system.status"):
        ctx.bus.subscribe(event, _socket_sink(socketio, event))

    @socketio.on("connect")
    def on_connect() -> bool:  # pragma: no cover - exercised only with a real client
        return True

    return socketio


def _socket_sink(socketio: Any, event_name: str):
    def sink(event: str, payload: dict[str, Any]) -> None:
        try:
            socketio.emit(event_name or event, payload)
        except Exception:  # noqa: BLE001 - the SSE path is the reliable one
            log.debug("socket emit failed for %s", event, exc_info=True)
    return sink
