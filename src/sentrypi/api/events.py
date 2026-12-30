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

from sentrypi.api.auth import DEFAULT_USERNAME, AuthError, AuthService, Session, bearer_token
from sentrypi.api.routes import SESSION_COOKIE_NAME, SSE_TICKET_PARAM
from sentrypi.core.events import EV_ALERT_SUMMARY, EV_SESSION

log = logging.getLogger(__name__)

HEARTBEAT_S = 15.0
MAX_QUEUE = 500

#: What both transports carry.
STREAM_EVENTS = (
    "alert.new",
    "alert.translated",
    "alert.updated",
    EV_ALERT_SUMMARY,
    "device.updated",
    "metrics.tick",
    "system.status",
    "bridge.active",
    "bridge.rolled_back",
    "remediation.updated",
)


def _sse(event: str, payload: dict[str, Any]) -> str:
    return f"event: {event}\ndata: {json.dumps(payload, default=str)}\n\n"


def register_events(flask_app: Any, ctx: Any, auth: AuthService | None = None) -> None:
    bp = Blueprint("sentrypi_events", __name__)

    def authenticated_session():
        """Resolve the caller, or raise AuthError.

        Accepts authentication via:
        - Authorization: Bearer <jwt> header
        - sentrypi_session HttpOnly cookie
        - ?sse_ticket= query parameter (short-lived, single-use SSE ticket)

        ``?token=`` is accepted for backward compatibility but deprecated in
        favor of ?sse_ticket=.
        """
        if auth is None:  # pragma: no cover - only when a caller forgets the service
            raise AuthError("Authentication is unavailable", status=503)
        # SSE ticket takes precedence when present.
        ticket = request.args.get(SSE_TICKET_PARAM) if hasattr(request, "args") else None
        if ticket:
            session_id = auth.consume_sse_ticket(ticket)
            if session_id is None:
                raise AuthError("Invalid or expired SSE ticket", code="sse_ticket_invalid")
            # Re-authenticate via session to get a fresh Session object.
            # consume_sse_ticket bound the ticket to a session_id; we need to
            # reconstruct the session. We look up the session directly.
            row = auth.sessions.get(session_id) if auth.sessions else None
            if row is None or row.get("revoked"):
                raise AuthError("Session unknown or revoked", code="session_unknown")
            # The bearer path enforces the session's absolute expiry; a ticket must not
            # outlive the session it was issued for.
            if time.time() > float(row.get("expires_ts") or 0):
                raise AuthError("Session expired", code="session_expired")
            user = auth.users.get(row["user_id"]) if auth.users else None
            if user is None:
                raise AuthError("Unknown user", code="user_unknown")
            session = Session(
                session_id=row["session_id"],
                user_id=row["user_id"],
                username=user.get("username", DEFAULT_USERNAME),
                must_change=bool(user.get("must_change")),
                totp_enabled=bool(user.get("totp_enabled")),
                mode=auth._mode_for(row["user_id"]),
            )
            if session.must_change:
                raise AuthError(
                    "Password change required before any other action",
                    status=403,
                    code="password_change_required",
                )
            return session
        token = (
            bearer_token(request.headers.get("Authorization"))
            or request.cookies.get(SESSION_COOKIE_NAME)
            or request.args.get("token")
        )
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
            for event in (*STREAM_EVENTS, EV_SESSION)
        ]

        @stream_with_context
        def generate():
            mode = session.mode
            try:
                yield _sse("hello", {"ts": time.time(), "hal": ctx.hal.mode,
                                     "mode": session.mode,
                                     "scenario": getattr(ctx, "runner", None) and ctx.runner.status()})
                # What changed while this page was not connected.
                yield _sse(EV_ALERT_SUMMARY, ctx.alert_summary())
                last = time.time()
                while True:
                    try:
                        event, payload = inbox.get(timeout=HEARTBEAT_S)
                    except queue.Empty:
                        event, payload = EV_SESSION, {}
                    # The connection outlives the request that was authenticated: the session may
                    # have ended since, or its mode been changed from another tab.
                    now_mode = auth.current_mode(session) if auth else None
                    if now_mode is None:
                        yield _sse("session.ended", {})
                        return
                    if now_mode != mode:
                        mode = now_mode
                        yield _sse("session.mode", {"mode": mode})
                    if event != EV_SESSION:
                        yield _sse(event, filtered(payload, mode))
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


def _socket_sid() -> str:
    """Flask-SocketIO attaches ``sid`` to the request at runtime; Flask's type stub
    has no such attribute, so read it explicitly rather than suppressing the check."""
    return str(getattr(request, "sid", ""))


def init_socketio(flask_app: Any, ctx: Any, auth: AuthService | None = None) -> Any:
    """Optional Socket.IO transport carrying the same events as SSE.

    The handshake must carry the same bearer token the REST API uses (``auth: {token}``
    from the client, or an ``Authorization`` header), and every payload is filtered by
    the listener's current mode. Until this was added, the socket was a public,
    unfiltered second copy of the feed: an anonymous client could connect and receive
    rule ids, MITRE techniques and addresses that T-UI-02 strips from the dashboard.
    """
    try:
        from flask_socketio import SocketIO  # noqa: PLC0415
    except ImportError:  # pragma: no cover
        log.warning("flask-socketio not installed; SSE remains available")
        return None

    socketio = SocketIO(flask_app, async_mode="threading", cors_allowed_origins=None)
    listeners: dict[str, tuple[str, list[Any]]] = {}

    def _token_from(auth_payload: Any) -> str | None:
        if isinstance(auth_payload, dict):
            token = auth_payload.get("token")
            if token:
                return str(token)
            token = bearer_token(auth_payload.get("authorization"))
            if token:
                return token
        return bearer_token(request.headers.get("Authorization"))

    def _session_for(token: str | None) -> Session:
        if auth is None:
            raise AuthError("Authentication is unavailable", status=503)
        session = auth.authenticate(token)
        if session.must_change:
            raise AuthError(
                "Password change required before any other action",
                status=403,
                code="password_change_required",
            )
        return session

    def _unsubscribe(sid: str) -> None:
        entry = listeners.pop(sid, None)
        if entry is None:
            return
        for unsubscribe_fn in entry[1]:
            unsubscribe_fn()

    @socketio.on("connect")
    def on_connect(auth_payload: Any = None) -> bool:
        token = _token_from(auth_payload)
        try:
            session = _session_for(token)
        except AuthError as exc:
            log.info("socket connection refused: %s", exc.message)
            return False
        sid = _socket_sid()
        assert token is not None  # authenticate() cannot succeed without one
        unsubs = [
            ctx.bus.subscribe(
                event, _socket_sink(socketio, event, sid, token, auth, _unsubscribe)
            )
            for event in STREAM_EVENTS
        ]
        listeners[sid] = (session.session_id, unsubs)
        return True

    @socketio.on("disconnect")
    def on_disconnect(*_args: Any) -> None:
        _unsubscribe(_socket_sid())

    return socketio


def _socket_sink(
    socketio: Any,
    event_name: str,
    sid: str,
    token: str,
    auth: AuthService | None,
    on_revoked: Any = None,
):
    """One subscription per client: resolve the session again so a mode change or a
    revoked session takes effect mid-connection instead of leaking stale detail."""

    def sink(event: str, payload: dict[str, Any]) -> None:
        if auth is None:  # pragma: no cover - connect() already refuses these
            return
        try:
            session = auth.authenticate(token)
        except AuthError:
            # Signed out mid-connection: drop the subscription instead of leaving a
            # dead listener on the bus for every event.
            if on_revoked is not None:
                on_revoked(sid)
            return
        if session.must_change:
            return
        # Local import: routes owns the single definition of what "technical" means.
        from sentrypi.api.routes import _filter_for_mode

        try:
            socketio.emit(event_name or event, _filter_for_mode(payload, session.mode), to=sid)
        except Exception:  # noqa: BLE001 - the SSE path is the reliable one
            log.debug("socket emit failed for %s", event, exc_info=True)
    return sink
