"""M12 — Flask application factory and the process entry point.

``python -m sentrypi.app`` starts:

* the appliance core (``Application``) in this process,
* the scenario runner (mock HAL) or the live tick loop (lab/real HAL),
* the REST API, the SSE stream, and the static dashboard.

The dashboard is intentionally a **build-free static bundle**. The blueprint specifies
Next.js with ``output: 'export'``; a static export is what the report actually requires
(no server components, no Node on the Pi), and shipping a single self-contained
``index.html`` + ``app.js`` means the appliance can serve its own UI with no build
toolchain, no ``node_modules`` and no offline asset fetch. The Next.js source can be
layered on later without touching the API — see README "Frontend".
"""

from __future__ import annotations

import argparse
import logging
import mimetypes
import os
import signal
import sys
import threading
import time
from pathlib import Path
from typing import Any

from flask import Flask, jsonify, redirect, request, send_from_directory

from sentrypi.api.auth import LIMIT_DEFAULT, AuthService
from sentrypi.api.events import init_socketio, register_events
from sentrypi.api.routes import SESSION_COOKIE_NAME, register_routes
from sentrypi.clock import Clock, FrozenClock
from sentrypi.context import Application
from sentrypi.services.backup import UpgradeRefused
from sentrypi.settings import Settings, get_settings
from sentrypi.storage.db import SchemaTooNew

log = logging.getLogger(__name__)

STATIC_DIR = Path(__file__).parent / "web" / "static"
#: The process ends with this when starting again cannot help (sysexits.h, EX_CONFIG). The
#: units name it in RestartPreventExitStatus, so systemd does not try for ever.
EXIT_NOT_STARTABLE = 78
STREAM_PATHS = ("/api/v1/events/stream",)

# Production mode is active when SENTRYPI_PRODUCTION=1 or SENTRYPI_ENV=prod.
# In production mode the Werkzeug development server is refused.


def configure_logging(level: str = "INFO") -> None:
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)-8s %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )


STATIC_TYPES = {
    ".js": "text/javascript", ".mjs": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml",
    ".webp": "image/webp", ".woff2": "font/woff2",
}


def create_app(
    settings: Settings | None = None,
    *,
    scenario: str | None = None,
    simulate: bool | None = None,
    speed: float = 300.0,
    step_s: int = 60,
    notify: bool | None = None,
    initial_password: str | None = None,
    activate_bridge: bool = False,
    production: bool | None = None,
    sim_ids: bool | None = None,
) -> Flask:
    settings = settings or get_settings()
    # Simulated IDS feed (mock hardware only): off unless asked for, here or in settings.
    if sim_ids is not None and sim_ids != bool(settings.sim_ids):
        settings = settings.model_copy(update={"sim_ids": sim_ids})
    configure_logging(settings.log_level)

    # Production mode: refuse the Werkzeug development server. A production
    # WSGI server (waitress, gunicorn) must be used instead.
    if production is None:
        production = settings.production

    # Simulation is a property of the HAL, not of how the process was started. The
    # shipped unit runs ``sentrypi`` with no flags; deriving the default from
    # ``settings.hal`` means a real appliance can never accidentally boot frozen
    # with the scenario runner attached (previously it did exactly that).
    if simulate is None:
        simulate = settings.hal == "mock"
    if settings.hal != "mock" and simulate:
        raise ValueError(
            f"HAL={settings.hal!r} cannot run in simulation mode; "
            "start with --no-simulate (and make sure the unit does the same)"
        )

    # In simulation the clock is frozen and the runner owns it, so a scenario replays
    # deterministically. In lab/real mode wall time is authoritative.
    clock: Clock = FrozenClock(start=time.time()) if simulate else Clock(settings.time_scale)

    if notify is None:
        notify = settings.notify_on

    ctx = Application(settings, clock=clock, scenario=scenario, notify=notify)
    auth = AuthService(
        ctx.users,
        ctx.sessions,
        secret_key=settings.secret_key,
        access_minutes=settings.jwt_access_min,
        idle_minutes=settings.idle_timeout_min,
        settings_repo=ctx.settings_repo,
        totp_encryption_key=settings.totp_encryption_key,
        sse_ticket_ttl_s=settings.sse_ticket_ttl_s,
        sse_ticket_max_uses=settings.sse_ticket_max_uses,
    )
    ctx.auth = auth
    auth.bootstrap(initial_password=initial_password)

    # Flask guesses content types from the operating system's table, and some (Windows) call
    # .mjs plain text. Browsers refuse to run a module that is not served as JavaScript.
    for extension, content_type in STATIC_TYPES.items():
        mimetypes.add_type(content_type, extension)
    flask_app = Flask(__name__, static_folder=str(STATIC_DIR), static_url_path="")
    flask_app.config.update(
        JSON_SORT_KEYS=False,
        SECRET_KEY=settings.secret_key,
        MAX_CONTENT_LENGTH=1 * 1024 * 1024,
    )
    flask_app.extensions["sentrypi"] = ctx

    @flask_app.after_request
    def _security_headers(response):
        """Baseline browser hardening; the appliance serves its own UI only."""
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self'; "
            "script-src 'self'; connect-src 'self'; frame-ancestors 'none'; "
            "base-uri 'none'; form-action 'self'",
        )
        if production and settings.session_cookie_secure:
            response.headers.setdefault(
                "Strict-Transport-Security",
                "max-age=31536000; includeSubDomains",
            )
        response.headers.setdefault(
            "Permissions-Policy",
            "geolocation=(), microphone=(), camera=(), "
            "payment=(), usb=(), magnetometer=(), gyroscope=(), accelerometer=()",
        )
        if request.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    limiter = _build_limiter(flask_app, settings)
    register_routes(flask_app, ctx, auth, limiter)
    register_events(flask_app, ctx, auth)
    flask_app.extensions["socketio"] = init_socketio(flask_app, ctx, auth)

    @flask_app.get("/")
    def index():
        """The landing page; a browser that is signed in goes straight to the console."""
        if request.cookies.get(SESSION_COOKIE_NAME):
            response = redirect("/console")
        else:
            response = send_from_directory(STATIC_DIR, "landing.html")
        response.headers["Vary"] = "Cookie"
        response.headers["Cache-Control"] = "no-cache"
        return response

    @flask_app.get("/welcome")
    def welcome():
        """The landing page, also while signed in."""
        return send_from_directory(STATIC_DIR, "landing.html")

    @flask_app.get("/console")
    def console():
        return send_from_directory(STATIC_DIR, "index.html")

    @flask_app.errorhandler(404)
    def not_found(_exc):
        return jsonify({"error": {"code": "not_found", "message": "No such endpoint"}}), 404

    @flask_app.errorhandler(429)
    def rate_limited(exc):
        return (
            jsonify(
                {
                    "error": {
                        "code": "rate_limited",
                        "message": "Too many requests. Rate limits protect the appliance.",
                    },
                    "detail": str(exc.description),
                }
            ),
            429,
        )

    @flask_app.errorhandler(500)
    def server_error(_exc):  # pragma: no cover
        log.exception("unhandled error")
        return jsonify({"error": {"code": "internal", "message": "Internal error"}}), 500

    ctx.start(activate_bridge=activate_bridge)

    if simulate:
        from sentrypi.sim.runner import ScenarioRunner

        runner = ScenarioRunner(ctx, speed=speed, step_s=step_s)
        ctx.runner = runner
        if scenario:
            runner.load(scenario)
        runner.start()
    else:
        _start_live_loop(ctx)

    log.info(
        "SentryPi ready — hal=%s env=%s cache=%s dashboard=http://127.0.0.1:5000/",
        ctx.hal.mode, settings.env, ctx.cache.backend_name(),
    )
    return flask_app


def client_rate_limit_key(peer: str, xff: str, trusted_proxies: list[str]) -> str:
    """Rate-limit key for one request.

    ``X-Forwarded-For`` is client-controlled. It is honoured only when the direct peer
    is itself a configured trusted proxy; otherwise any LAN client could rotate a fake
    header to get a fresh login budget on every request (FR-19 bypass). Behind a
    trusted proxy, the chain is walked from the right to the first untrusted hop.
    """
    if not trusted_proxies or peer not in trusted_proxies:
        return peer
    for hop in reversed([h.strip() for h in xff.split(",") if h.strip()]):
        if hop not in trusted_proxies:
            return hop
    return peer


def _build_limiter(flask_app: Flask, settings: Settings) -> Any:
    """Flask-Limiter, exempting static assets and the long-lived event stream.

    When behind a trusted reverse proxy, the client IP is taken from
    ``X-Forwarded-For`` (first hop from a trusted proxy) so rate limits are
    per-client rather than per-proxy.
    """
    try:
        from flask_limiter import Limiter
        from flask_limiter.util import get_remote_address
    except ImportError:  # pragma: no cover
        log.warning("Flask-Limiter not installed; rate limiting is disabled")
        return None

    trusted_proxies = list(getattr(settings, "trusted_proxies", []) or [])

    def key_func() -> str:
        """Client IP: direct connection, or first untrusted hop from a trusted proxy."""
        return client_rate_limit_key(
            get_remote_address(), request.headers.get("X-Forwarded-For", ""), trusted_proxies
        )

    def exempt() -> bool:
        """Static assets and the SSE stream are not counted against the API budget."""
        try:
            path = request.path
        except RuntimeError:  # outside a request context
            return True
        return path in STREAM_PATHS or not path.startswith("/api/")

    return Limiter(
        key_func=key_func,
        app=flask_app,
        default_limits=[LIMIT_DEFAULT],
        default_limits_exempt_when=exempt,
        storage_uri="memory://",
        headers_enabled=True,
    )


def _start_live_loop(ctx: Application, interval_s: float = 1.0) -> threading.Thread:
    """Tick the pipeline on wall time for lab/real deployments."""

    def loop() -> None:
        while not ctx.stopping.is_set():
            started = time.monotonic()
            try:
                ctx.tick()
            except Exception:  # noqa: BLE001 - the loop must survive a bad tick
                log.exception("tick failed")
            # Work counts towards the interval, so a busy network does not slow the ticks
            # down; the minimum leaves the web server some time when it does not fit.
            ctx.stopping.wait(max(0.05, interval_s - (time.monotonic() - started)))

    thread = threading.Thread(target=loop, name="sentrypi-tick", daemon=True)
    thread.start()
    ctx.tick_thread = thread
    return thread


def _sim_ids_default(flag: bool | None, settings: Settings) -> bool:
    """The command line replays recorded Snort alerts on mock hardware unless told not to."""
    if flag is not None:
        return flag
    if settings.sim_ids is not None:
        return settings.sim_ids
    return settings.hal == "mock"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sentrypi", description="SentryPi appliance server")
    parser.add_argument("--host", default=os.environ.get("SENTRYPI_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("SENTRYPI_PORT", "5000")))
    parser.add_argument("--scenario", default=None, help="start on a specific scenario")
    parser.add_argument(
        "--simulate", dest="simulate", action="store_true", default=None,
        help="force deterministic simulation (default: only for HAL=mock)",
    )
    parser.add_argument(
        "--no-simulate", dest="simulate", action="store_false",
        help="use wall-clock ticks (lab/real)",
    )
    parser.add_argument("--speed", type=float, default=float(os.environ.get("SENTRYPI_SIM_SPEED", "300")),
                        help="simulated seconds per wall second")
    parser.add_argument("--activate-bridge", action="store_true", help="bring br0 up at startup")
    parser.add_argument("--password", default=os.environ.get("SENTRYPI_INITIAL_PASSWORD"),
                        help="initial admin password (first boot only)")
    parser.add_argument(
        "--sim-ids", dest="sim_ids", action="store_true", default=None,
        help="replay recorded Snort alerts into the SOC view (default: on for HAL=mock)",
    )
    parser.add_argument("--no-sim-ids", dest="sim_ids", action="store_false",
                        help="do not replay recorded Snort alerts")
    parser.add_argument("--debug", action="store_true")
    parser.add_argument(
        "--production",
        dest="production",
        action="store_true",
        default=None,
        help="production mode: refuses Werkzeug dev server, requires production WSGI",
    )
    args = parser.parse_args(argv)

    settings = get_settings()
    production = args.production or settings.production
    try:
        app = create_app(
            settings,
            scenario=args.scenario,
            simulate=args.simulate,
            speed=args.speed,
            activate_bridge=args.activate_bridge,
            initial_password=args.password,
            production=production,
            sim_ids=_sim_ids_default(args.sim_ids, settings),
        )
    except (SchemaTooNew, UpgradeRefused) as exc:
        log.error("SentryPi did not start: %s", exc)
        return EXIT_NOT_STARTABLE

    # Production mode: never start the Werkzeug development server. Operators
    # must use waitress, gunicorn, or another production WSGI server via the
    # WSGI application object (``sentrypi.app:create_app``).
    if production:
        log.error(
            "Refusing to start Werkzeug development server in production mode. "
            "Use a production WSGI server (waitress/gunicorn) with the WSGI "
            "application object from sentrypi.app:create_app."
        )
        return 2

    # systemd stops the service with SIGTERM, which would end Python on the spot: nothing
    # saved, a scan or an alert cut off in the middle.
    signal.signal(signal.SIGTERM, lambda _signum, _frame: sys.exit(0))
    socketio = app.extensions.get("socketio")
    try:
        if socketio is not None and os.environ.get("SENTRYPI_USE_SOCKETIO") == "1":
            socketio.run(app, host=args.host, port=args.port, debug=args.debug, allow_unsafe_werkzeug=True)
        else:
            app.run(host=args.host, port=args.port, debug=args.debug, threaded=True, use_reloader=False)
    finally:
        app.extensions["sentrypi"].stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
