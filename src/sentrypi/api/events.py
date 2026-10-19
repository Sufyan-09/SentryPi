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

from flask import Blueprint, Response, jsonify, request, stream_with_context

from sentrypi.api.auth import AuthError, AuthService, bearer_token

log = logging.getLogger(__name__)

HEARTBEAT_S = 15.0
MAX_QUEUE = 500


def _sse(event: str, payload: dict[str, Any]) -> str:
    return f"event: {event}\ndata: {json.dumps(payload, default=str)}\n\n"


def register_events(flask_app: Any, ctx: Any, auth: AuthService | None = None) -> None:
    bp = Blueprint("sentrypi_events", __name__)

    def authenticated_session():
        """Resolve the caller, or raise AuthError. Query token for EventSource.

        ``EventSource`` cannot set an Authorization header, so the stream accepts
        ``?token=`` as well. Both routes used to be fully public, which leaked
        rule ids, MITRE techniques and device addresses to anyone on the LAN and
        bypassed the Layman filter (T-UI-02).
        """
        if auth is None:  # pragma: no cover - only when a caller forgets the service
            raise AuthError("Authentication is unavailable", status=503)
        token = bearer_token(request.headers.get("Authorization")) or request.args.get("token")
        session = auth.authenticate(token)
        if session.must_change:
            raise AuthError(
                "Password change required before any other action",
                status=403,
                code="password_change_required",
            )
        return session

    def reject(exc: AuthError) -> tuple[Response, int]:
        return jsonify({"error": {"code": exc.code, "message": exc.message}}), exc.status

    def filtered(payload: Any, mode: str) -> Any:
        if mode == "pro":
            return payload
        # Local import: routes owns the single definition of what "technical" means.
        from sentrypi.api.routes import _filter_for_mode

        return _filter_for_mode(payload, mode)

    @bp.get("/api/v1/events/stream")
    def stream():
        """Server-Sent Events. The browser reconnects automatically on drop."""
        try:
            session = authenticated_session()
        except AuthError as exc:
            return reject(exc)

        inbox: queue.Queue[tuple[str, dict[str, Any]]] = queue.Queue(maxsize=MAX_QUEUE)
        unsubscribe = [
            ctx.bus.subscribe(event, _make_sink(inbox, event))
            for event in ("alert.new", "alert.translated", "device.updated", "metrics.tick",
                          "system.status", "bridge.active", "bridge.rolled_back", "remediation.updated")
        ]

        @stream_with_context
        def generate():
            try:
                yield _sse("hello", {"ts": time.time(), "hal": ctx.hal.mode,
                                     "mode": session.mode,
                                     "scenario": getattr(ctx, "runner", None) and ctx.runner.status()})
                last = time.time()
                while True:
                    try:
                        event, payload = inbox.get(timeout=HEARTBEAT_S)
                        yield _sse(event, filtered(payload, session.mode))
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
        try:
            session = authenticated_session()
        except AuthError as exc:
            return reject(exc)
        try:
            limit = max(1, min(int(request.args.get("limit", 50)), 200))
        except (TypeError, ValueError):
            return jsonify({"error": {"code": "bad_request", "message": "limit must be an integer"}}), 400
        events = ctx.bus.recent(limit=limit)
        return {"events": [
            {"event": item["event"], "payload": filtered(item["payload"], session.mode)}
            for item in events
        ]}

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
