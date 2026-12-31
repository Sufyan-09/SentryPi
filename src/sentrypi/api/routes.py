"""M12 — REST API (FR-16, FR-17, FR-19, FR-21).

Every route is registered against a live ``Application``, so there is no import-time
global state and a test can spin up a completely isolated instance.

Three cross-cutting behaviours:

* **Auth is opt-out, not opt-in.** ``register_routes`` wraps each handler in
  ``_guard`` unless the route is explicitly listed as public (login, health). A new
  endpoint is therefore private by default — the failure mode of forgetting to secure
  a route is a locked door, not an open one.
* **Same-origin required for mutations.** A destructive POST from a foreign Origin is
  refused, so a page in another tab cannot drive the appliance.
* **The Layman/Pro mode is enforced server-side too.** Layman responses do not carry
  rule ids, CVE ids or MITRE techniques (T-UI-02), so the toggle is not merely a CSS
  class that a curious user can inspect around.
"""

from __future__ import annotations

import json
import logging
from dataclasses import asdict, is_dataclass
from typing import Any

from flask import Blueprint, Flask, Response, g, jsonify, make_response, request

from sentrypi.api.auth import (
    LIMIT_LOGIN,
    LIMIT_REMEDIATION,
    AuthError,
    AuthService,
    bearer_token,
)
from sentrypi.api.plain import home_status, plain_name, plain_text
from sentrypi.api.soc import engine_services, pro_only, register_soc_routes
from sentrypi.context import OperationBusy, OperationRefused
from sentrypi.core.events import EV_ALERT_UPDATED, EV_SESSION
from sentrypi.core.models import ALERT_STATUSES, OPEN_ALERT_STATUSES, OWNER_ALERT_STATUSES
from sentrypi.services.backup import BackupError
from sentrypi.services.geomap import build_map
from sentrypi.services.nmap import PortScanRefused
from sentrypi.services.onboarding.consent import (
    CONSENT_DETAILS,
    CONSENT_DETAILS_PRO,
    CONSENT_TEXT,
    CONSENT_VERSION,
)
from sentrypi.services.onboarding.permits import STORE_ERRORS, NotStored
from sentrypi.services.overview import for_home
from sentrypi.services.remediation.service import (
    ConfirmationRequired,
    InvalidTarget,
    ProtectedTarget,
    RemediationError,
)
from sentrypi.services.threatintel import is_public_ip
from sentrypi.services.vulnscan.permission import (
    DEFAULT_DAYS,
    MAX_DAYS,
    PERMISSION_DETAILS,
    PERMISSION_TEXT,
)

log = logging.getLogger(__name__)

PUBLIC_ROUTES = {
    ("GET", "/api/v1/health"),
    ("POST", "/api/v1/auth/login"),
    ("POST", "/api/v1/auth/recovery"),
    ("GET", "/api/v1/onboarding/state"),
}

PRO_KEYS = {
    "rule_id",
    "mitre",
    "cve_id",
    "cvss",
    "evidence",
    "threshold",
    "observed",
    "score",
    "features",
    "signature_id",
    "dedup_key",
    "src_ip",
    "dest_ip",
    "dest_port",
    "device_id",
    "checksum",
    "port",
    "product",
    "version",
    # Device-identifying fields that must not appear in Layman (plain-English)
    # responses. ``device_id`` is intentionally kept because the drawer and the
    # verification queue use it as a routing handle; it is never rendered.
    "mac",
    "ip",
    "hostname",
    "vendor",
    "model",
    "services",
    "class_reason",
    "class_source",
    # Remediation: the address or hardware address acted on. ``device_name`` says it in words.
    "target",
    "params",
    "destinations",
    # A finding's link, which holds the CVE number.
    "url",
}
# Text written for both modes, which can name an address or a rule.
_TEXT_KEYS = {"title", "description", "translation", "summary", "detail", "error", "last_error", "cve_error",
              "result", "skipped_reason", "reason"}
_NAME_KEYS = {"display_name", "device_name"}

# --- Cookie session / CSRF / SSE ticket constants ---
SESSION_COOKIE_NAME = "sentrypi_session"
CSRF_TOKEN_NAME = "sentrypi_csrf"
CSRF_HEADER_NAME = "X-CSRF-Token"
SSE_TICKET_PARAM = "sse_ticket"

# State-changing methods that require CSRF validation when cookie auth is used.
_STATE_CHANGING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


# ---------------------------------------------------------------------------
def _error(code: str, message: str, status: int) -> tuple[Response, int]:
    return jsonify({"error": {"code": code, "message": message}}), status


def _ok(payload: Any, status: int = 200) -> tuple[Response, int]:
    return jsonify(payload), status


def _int_arg(name: str, default: int, *, lo: int = 1, hi: int = 1000) -> int:
    """Parse a bounded integer query parameter, raising ValueError on garbage."""
    raw = request.args.get(name)
    value = default if raw is None else int(raw)
    if not lo <= value <= hi:
        raise ValueError(f"{name} must be between {lo} and {hi}")
    return value


def _as_bool(value: Any, default: bool = True) -> bool:
    """Boolean field that does not treat the string "false" as true."""
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on"}
    return bool(value)


def _json_object(allowed: set[str] | None = None) -> dict[str, Any]:
    """The JSON object sent, ``{}`` when nothing was. Raises ``ValueError`` on anything else.

    For routes that act on the network: a body that could not be read must not be taken for
    "no restrictions given". With ``allowed``, neither must a misspelt field.
    """
    if not request.get_data(cache=True):
        return {}
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        raise ValueError("the request body must be a JSON object")
    unknown = set(body) - allowed if allowed is not None else set()
    if unknown:
        raise ValueError(f"unknown field(s): {', '.join(sorted(unknown))}")
    return body


class BadBody(ValueError):
    """The body is JSON, but not an object. Answered with 400 for every route."""


def _sent() -> dict[str, Any]:
    """The JSON object sent; ``{}`` when nothing readable was. For routes that check each field."""
    body = request.get_json(silent=True)
    if body is None:
        return {}
    if not isinstance(body, dict):
        raise BadBody("the request body must be a JSON object")
    return body


def _plain_json(payload: Any) -> Any:
    """Status objects (dataclasses) as the dictionaries the client gets, so they can be filtered."""
    return json.loads(json.dumps(payload, default=lambda o: asdict(o) if is_dataclass(o) and not isinstance(o, type) else str(o)))


def _bad_request(message: str) -> tuple[Response, int]:
    return _error("bad_request", message, 400)


def _get_token_from_request() -> str | None:
    """Resolve the bearer token from the session cookie first, then the
    Authorization header. Cookie auth takes precedence so that a stolen
    Authorization header cannot bypass an HttpOnly cookie session."""
    token = request.cookies.get(SESSION_COOKIE_NAME)
    if token:
        return token
    return bearer_token(request.headers.get("Authorization"))


def _get_csrf_token_from_request() -> str | None:
    """Resolve the CSRF token from the X-CSRF-Token header."""
    return request.headers.get(CSRF_HEADER_NAME)


def _csrf_cookie_value() -> str | None:
    """Return the CSRF token cookie value, or None if not set."""
    return request.cookies.get(CSRF_TOKEN_NAME)


def _require_csrf() -> tuple[Response, int] | None:
    """Require a valid CSRF token for state-changing requests when cookie auth
    is in use. Returns an error response if CSRF is missing/invalid, or None
    when CSRF is not required (e.g. Authorization-header auth, safe methods,
    public routes that precede authentication)."""
    # Public routes (login, recovery, onboarding state, health) precede
    # authentication and cannot require a CSRF cookie that doesn't exist yet.
    if (request.method, request.path) in PUBLIC_ROUTES:
        return None
    # CSRF only applies when the session cookie is what authenticates the caller. A
    # bearer token is an unforgeable secret, so it exempts a request that has no cookie
    # or proves to know the cookie's own token. Any other Authorization header does not:
    # the cookie wins in ``_get_token_from_request``, and a browser adds a proxy's Basic
    # credentials to forged requests too.
    cookie = request.cookies.get(SESSION_COOKIE_NAME)
    if request.headers.get("Authorization") and (
        not cookie or bearer_token(request.headers.get("Authorization")) == cookie
    ):
        return None
    if request.method not in _STATE_CHANGING_METHODS:
        return None
    cookie_token = _csrf_cookie_value()
    header_token = _get_csrf_token_from_request()
    if not cookie_token or not header_token or cookie_token != header_token:
        return _error("csrf_required", "CSRF token missing or mismatched", 403)
    return None


def _filter_for_mode(payload: Any, mode: str, keep: frozenset[str] = frozenset()) -> Any:
    """Strip technical identifiers from Layman responses (T-UI-02).

    ``keep`` names keys that stay even in Layman mode because the client needs
    them to *address* a resource — ``device_id`` on device payloads, without
    which the drawer and the verification queue would request
    ``/api/v1/devices/undefined``. The UI never renders those keys in Layman
    mode; they are routing handles, not displayed detail.
    """
    if mode == "pro":
        return payload
    if isinstance(payload, list):
        return [_filter_for_mode(item, mode, keep) for item in payload]
    if isinstance(payload, dict):
        return {
            key: plain_text(value) if key in _TEXT_KEYS and isinstance(value, str)
            else plain_name(value) if key in _NAME_KEYS and isinstance(value, str)
            else _filter_for_mode(value, mode, keep)
            for key, value in payload.items()
            if key not in PRO_KEYS or key in keep
        }
    return payload


_DEVICE_KEYS = frozenset({"device_id"})
# Port-scan runs keep their routing handles in Home mode.
_SCAN_KEYS = frozenset({"device_id"})
MAX_SCAN_PORTS = 1024


def _parse_ports(value: Any) -> list[int] | None:
    """``None`` (use the default list) or a list of 1-1024 port numbers."""
    if value is None or value == []:
        return None
    if not isinstance(value, list) or len(value) > MAX_SCAN_PORTS:
        raise ValueError(f"ports must be a list of at most {MAX_SCAN_PORTS} numbers")
    ports = []
    for item in value:
        if isinstance(item, bool) or not isinstance(item, int) or not 1 <= item <= 65535:
            raise ValueError("each port must be a whole number from 1 to 65535")
        ports.append(item)
    return ports


def _backup_view(metadata: Any) -> dict[str, Any]:
    """What the dashboard needs about a backup; server paths are left out."""
    return {
        "backup_id": metadata.backup_id,
        "timestamp": metadata.timestamp,
        "schema_version": metadata.schema_version,
        "size": metadata.total_size,
        "encrypted": metadata.encrypted,
        "notes": metadata.notes,
    }


ALERT_NOTE_MAX = 200
ALERT_MUTE_HOURS_MAX = 24 * 30


def _status_filter(value: str) -> tuple[str, ...] | None:
    """``status`` query value: all (default), open, closed, or one status."""
    if value in ("", "all"):
        return None
    if value == "open":
        return OPEN_ALERT_STATUSES
    if value == "closed":
        return tuple(s for s in ALERT_STATUSES if s not in OPEN_ALERT_STATUSES)
    if value in ALERT_STATUSES:
        return (value,)
    raise ValueError(f"status must be all, open, closed or one of {', '.join(ALERT_STATUSES)}")


def _parse_alert_status(body: dict[str, Any]) -> dict[str, Any]:
    unknown = set(body) - {"status", "note", "mute_hours"}
    if unknown:
        raise ValueError(f"unknown field(s): {', '.join(sorted(unknown))}")
    status = body.get("status")
    if status not in OWNER_ALERT_STATUSES:
        raise ValueError(f"status must be one of {', '.join(OWNER_ALERT_STATUSES)}")
    note = body.get("note")
    if note is not None:
        note = _clean_text(note, "note", ALERT_NOTE_MAX) or None
    mute_hours = body.get("mute_hours", 0)
    if mute_hours is None:
        mute_hours = 0
    if isinstance(mute_hours, bool) or not isinstance(mute_hours, int):
        raise ValueError("mute_hours must be a whole number of hours")
    if not 0 <= mute_hours <= ALERT_MUTE_HOURS_MAX:
        raise ValueError(f"mute_hours must be between 0 and {ALERT_MUTE_HOURS_MAX}")
    if mute_hours and status != "dismissed":
        raise ValueError("only a dismissed alert can mute similar alerts")
    return {"status": status, "note": note, "mute_hours": mute_hours}


DEVICE_NAME_MAX = 64
DEVICE_LABEL_MAX = 32
DEVICE_LABELS_MAX = 10


def _clean_text(value: Any, field: str, limit: int) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field} must be text")
    text = " ".join(value.split())  # collapses newlines and runs of spaces
    if len(text) > limit:
        raise ValueError(f"{field} must be at most {limit} characters")
    if any(not ch.isprintable() for ch in text):
        raise ValueError(f"{field} contains characters that cannot be shown")
    return text


def _parse_device_edit(body: dict[str, Any]) -> dict[str, Any]:
    """Validate a PATCH /devices/<id> body: ``name``, ``labels`` and ``fragile``."""
    unknown = set(body) - {"name", "labels", "fragile"}
    if unknown:
        raise ValueError(f"unknown field(s): {', '.join(sorted(unknown))}")
    if not body:
        raise ValueError("nothing to change: send name, labels or fragile")
    edit: dict[str, Any] = {}
    if "name" in body:
        if body["name"] is None:
            edit["clear_name"] = True
        else:
            name = _clean_text(body["name"], "name", DEVICE_NAME_MAX)
            if name:
                edit["name"] = name
            else:
                edit["clear_name"] = True
    if "labels" in body:
        raw = body["labels"]
        if not isinstance(raw, list):
            raise ValueError("labels must be a list of text")
        labels: list[str] = []
        for item in raw:
            label = _clean_text(item, "label", DEVICE_LABEL_MAX)
            if label and label not in labels:
                labels.append(label)
        if len(labels) > DEVICE_LABELS_MAX:
            raise ValueError(f"at most {DEVICE_LABELS_MAX} labels")
        edit["labels"] = labels
    if "fragile" in body:
        if not isinstance(body["fragile"], bool):
            raise ValueError("fragile must be true or false")
        edit["fragile"] = body["fragile"]
    return edit


def _same_origin() -> bool:
    """A state-changing request must come from our own origin."""
    origin = request.headers.get("Origin")
    if not origin:
        return True  # non-browser client; the bearer token is the control
    host = request.host_url.rstrip("/")
    return origin.rstrip("/") in {host, host.replace("http://", "https://")}


# ---------------------------------------------------------------------------
def register_routes(flask_app: Flask, ctx: Any, auth: AuthService, limiter: Any = None) -> None:
    bp = Blueprint("sentrypi", __name__)

    @bp.errorhandler(BadBody)
    def bad_body(exc: BadBody):
        return _bad_request(str(exc))

    def limit(spec: str):
        if limiter is None:
            def decorator(fn):
                return fn
        else:
            def decorator(fn):
                return limiter.limit(spec)(fn)
        return decorator

    def handler(fn):
        """Auth guard wrapper. Private unless the route is in PUBLIC_ROUTES."""
        route_path = fn.__route__  # set by _route below
        method = fn.__method__
        public = (method, route_path) in PUBLIC_ROUTES

        def wrapper(*args, **kwargs):
            if method in {"POST", "PUT", "PATCH", "DELETE"} and not _same_origin():
                return _error("bad_origin", "Cross-origin request refused", 403)
            # CSRF validation for cookie-authenticated state-changing requests.
            csrf_err = _require_csrf()
            if csrf_err is not None:
                return csrf_err
            if public:
                # Best-effort session: a public route must work before login (the
                # onboarding wizard, health probes) but may still serve richer
                # content to a signed-in caller — otherwise the authenticated half
                # of /api/v1/onboarding/state is unreachable over HTTP.
                g.session = None
                g.mode = "layman"
                token = _get_token_from_request()
                if token:
                    try:
                        g.session = auth.authenticate(token)
                        g.mode = g.session.mode
                    except AuthError:
                        g.session = None
                return fn(*args, **kwargs)
            token = _get_token_from_request()
            try:
                session = auth.authenticate(token)
                auth.require_password_change(session, request.path)
            except AuthError as exc:
                return _error(exc.code, exc.message, exc.status)
            g.session = session
            g.mode = session.mode
            return fn(*args, **kwargs)

        wrapper.__name__ = fn.__name__
        return wrapper

    def _route(path: str, method: str = "GET", **options):
        def decorator(fn):
            fn.__route__ = path
            fn.__method__ = method
            bp.add_url_rule(path, endpoint=f"{method.lower()}_{fn.__name__}", view_func=handler(fn),
                            methods=[method], **options)
            return fn
        return decorator

    def get(path: str, **options):
        return _route(path, "GET", **options)

    def post(path: str, **options):
        return _route(path, "POST", **options)

    # --------------------------------------------------------------- health
    @get("/api/v1/health")
    def health():
        return _ok(
            {
                "status": "ok",
                "single_user": True,
                "requires_password_change": (
                    auth.users.get_by_username("admin") or {}
                ).get("must_change", 1)
                and auth.users.count() > 0,
                "offline_capable": True,
            }
        )

    # --------------------------------------------------------------- auth
    @post("/api/v1/auth/login")
    @limit(LIMIT_LOGIN)
    def login():
        body = _sent()
        try:
            token, session = auth.login(
                str(body.get("username", "")),
                str(body.get("password", "")),
                totp_code=body.get("totp"),
                user_agent=request.headers.get("User-Agent", ""),
                remote_addr=request.remote_addr or "",
                replaces=request.cookies.get(SESSION_COOKIE_NAME),
            )
        except AuthError as exc:
            return _error(exc.code, exc.message, exc.status)
        ctx.bus.publish(EV_SESSION, {})  # this browser's earlier session may have ended
        csrf_token = auth.csrf_token_value()
        app_settings = ctx.settings
        secure = bool(getattr(app_settings, "session_cookie_secure", False))
        samesite = str(getattr(app_settings, "session_cookie_samesite", "lax"))
        cookie_path = getattr(app_settings, "session_cookie_path", "/")
        # HttpOnly session cookie: JavaScript cannot read it, reducing XSS
        # token-theft impact. The CSRF cookie is non-HttpOnly so the frontend
        # can read it for the X-CSRF-Token header.
        json_body, status = _ok(
            {
                "session": session.to_dict(),
                "csrf_token": csrf_token,
            }
        )
        response = make_response(json_body)
        response.set_cookie(
            SESSION_COOKIE_NAME,
            token,
            httponly=True,
            secure=secure,
            samesite=samesite,
            path=cookie_path,
        )
        response.set_cookie(
            CSRF_TOKEN_NAME,
            csrf_token,
            httponly=False,
            secure=secure,
            samesite=samesite,
            path=cookie_path,
        )
        return response, status

    @get("/api/v1/auth/session")
    def session_info():
        return _ok(g.session.to_dict())

    @post("/api/v1/auth/logout")
    def logout():
        auth.logout(g.session)
        ctx.bus.publish(EV_SESSION, {})
        app_settings = ctx.settings
        cookie_path = getattr(app_settings, "session_cookie_path", "/")
        json_body, status = _ok({"ok": True})
        response = make_response(json_body)
        response.delete_cookie(SESSION_COOKIE_NAME, path=cookie_path)
        response.delete_cookie(CSRF_TOKEN_NAME, path=cookie_path)
        return response, status

    @post("/api/v1/auth/refresh")
    def refresh_token():
        """Rotate the JWT for an active session (the idle timeout still applies)."""
        token = auth.refresh(g.session)
        app_settings = ctx.settings
        secure = bool(getattr(app_settings, "session_cookie_secure", False))
        samesite = str(getattr(app_settings, "session_cookie_samesite", "lax"))
        cookie_path = getattr(app_settings, "session_cookie_path", "/")
        json_body, status = _ok({"session": g.session.to_dict()})
        response = make_response(json_body)
        response.set_cookie(
            SESSION_COOKIE_NAME,
            token,
            httponly=True,
            secure=secure,
            samesite=samesite,
            path=cookie_path,
        )
        return response, status

    @get("/api/v1/auth/csrf")
    def csrf_token():
        """Return a CSRF token for cookie-authenticated state-changing requests.

        The token is also set as a non-HttpOnly cookie so the frontend can read
        it and send it back in the ``X-CSRF-Token`` header.
        """
        csrf_token = auth.csrf_token_value()
        app_settings = ctx.settings
        secure = bool(getattr(app_settings, "session_cookie_secure", False))
        samesite = str(getattr(app_settings, "session_cookie_samesite", "lax"))
        cookie_path = getattr(app_settings, "session_cookie_path", "/")
        json_body, status = _ok({"csrf_token": csrf_token})
        response = make_response(json_body)
        response.set_cookie(
            CSRF_TOKEN_NAME,
            csrf_token,
            httponly=False,
            secure=secure,
            samesite=samesite,
            path=cookie_path,
        )
        return response, status

    @post("/api/v1/auth/sse-ticket")
    def sse_ticket():
        """Issue a short-lived, single-use ticket for SSE authentication.

        Instead of sending the long-lived JWT in the SSE query string
        (?token=...), the browser obtains a ticket here and sends it as
        ?sse_ticket=... to /api/v1/events/stream. The ticket binds to the
        current session and expires after ``sse_ticket_ttl_s`` seconds.
        """
        app_settings = ctx.settings
        if not getattr(app_settings, "sse_ticket_enabled", False):
            return _error(
                "feature_disabled",
                "SSE ticket authentication is not enabled",
                403,
            )
        ticket = auth.create_sse_ticket(g.session.session_id)
        return _ok(
            {"ticket": ticket, "ttl_s": int(getattr(app_settings, "sse_ticket_ttl_s", 300))}
        )

    @post("/api/v1/auth/change-password")
    def change_password():
        body = _sent()
        try:
            auth.change_password(g.session, str(body.get("current", "")), str(body.get("new", "")))
        except AuthError as exc:
            return _error(exc.code, exc.message, exc.status)
        ctx.bus.publish(EV_SESSION, {})  # the other sessions have ended
        # Return the rotated session too: the client must drop its stale
        # ``must_change`` flag or it stays stuck on the password screen.
        token = auth.issue_token(g.session.session_id)
        app_settings = ctx.settings
        secure = bool(getattr(app_settings, "session_cookie_secure", False))
        samesite = str(getattr(app_settings, "session_cookie_samesite", "lax"))
        cookie_path = getattr(app_settings, "session_cookie_path", "/")
        json_body, status = _ok(
            {
                "ok": True,
                "session": g.session.to_dict(),
            }
        )
        response = make_response(json_body)
        response.set_cookie(
            SESSION_COOKIE_NAME,
            token,
            httponly=True,
            secure=secure,
            samesite=samesite,
            path=cookie_path,
        )
        return response, status

    @post("/api/v1/auth/totp/begin")
    def totp_begin():
        return _ok(auth.begin_totp(g.session))

    @post("/api/v1/auth/totp/confirm")
    def totp_confirm():
        try:
            auth.confirm_totp(g.session, str(_sent().get("code", "")))
        except AuthError as exc:
            return _error(exc.code, exc.message, exc.status)
        return _ok({"ok": True, "totp_enabled": True})

    @post("/api/v1/auth/totp/disable")
    def totp_disable():
        try:
            auth.disable_totp(g.session, str(_sent().get("password", "")))
        except AuthError as exc:
            return _error(exc.code, exc.message, exc.status)
        return _ok({"ok": True, "totp_enabled": False})

    @post("/api/v1/auth/recovery")
    @limit(LIMIT_LOGIN)
    def recovery():
        """Unauthenticated by design: this is the way back in when MFA is lost."""
        key = str(_sent().get("key", ""))
        try:
            temporary = auth.use_recovery_key(key)
        except AuthError as exc:
            return _error(exc.code, exc.message, exc.status)
        return _ok({"ok": True, "temporary_password": temporary, "must_change": True})

    @post("/api/v1/auth/regenerate-recovery-key")
    def regenerate_recovery():
        try:
            key = auth.regenerate_recovery_key(
                g.session, str(_sent().get("password", ""))
            )
        except AuthError as exc:
            return _error(exc.code, exc.message, exc.status)
        return _ok({"recovery_key": key, "shown_once": True})

    # --------------------------------------------------------------- status
    @get("/api/v1/status")
    def status():
        payload = ctx.status()
        return _ok(payload if g.mode == "pro" else _filter_for_mode(_plain_json(home_status(payload)), g.mode))

    @get("/api/v1/services")
    def services():
        """What each part of SentryPi is doing: its state, and in Professional mode its record counters and last error."""
        rows = engine_services(ctx)
        return _ok({"now": ctx.clock.now(), "services": rows if g.mode == "pro" else for_home(rows)})

    @get("/api/v1/capture")
    def capture():
        """Live capture: packets received, analysed and dropped, interface state, and each device's traffic since start."""
        now = ctx.clock.now()
        names = {d.device_id: d.display_name for d in ctx.devices.list(limit=5000)}
        return _ok(_filter_for_mode(
            {
                "now": now,
                "source": ctx.capture_status(),
                "devices": [
                    {"device_id": device_id, "display_name": names[device_id],
                     "is_appliance": device_id in ctx.appliance_ids, **traffic}
                    for device_id, traffic in ctx.traffic.snapshot(now).items() if device_id in names
                ],
            },
            g.mode, _DEVICE_KEYS,
        ))

    @get("/api/v1/snort/status")
    def snort_status():
        return _ok(ctx.snort.status())

    @get("/api/v1/rules")
    def rules():
        described = ctx.rules.describe()
        if g.mode != "pro":
            described = [{k: v for k, v in rule.items() if k not in ("id", "report_rule")} for rule in described]
        return _ok(_filter_for_mode(described, g.mode))

    @get("/api/v1/mitre")
    def mitre():
        """ATT&CK techniques each rule declares (Professional mode)."""
        refused = pro_only()
        if refused:
            return refused
        declared = {s.id: list(s.mitre) for s in ctx.rules.specs}
        return _ok(ctx.mitre.coverage_report(declared))

    # --------------------------------------------------------------- SOC view
    register_soc_routes(get, ctx)

    # --------------------------------------------------------------- devices
    @get("/api/v1/devices")
    def devices():
        now = ctx.clock.now()
        payload = []
        traffic = ctx.metrics.hourly_traffic(now - 24 * 3600)
        for device in ctx.devices.list():
            item = device.to_dict()
            item["traffic"] = {"series": traffic.get(device.device_id, [])}
            item["grace"] = ctx.grace.describe(device, now)
            item["recent"] = ctx.devices.events(device.device_id, limit=10)
            item["is_appliance"] = device.device_id in ctx.appliance_ids
            payload.append(item)
        return _ok(_filter_for_mode(payload, g.mode, _DEVICE_KEYS))

    @get("/api/v1/devices/<device_id>")
    def device_detail(device_id: str):
        device = ctx.devices.get(device_id)
        if device is None:
            return _error("not_found", "No such device", 404)
        now = ctx.clock.now()
        return _ok(
            _filter_for_mode(
                {
                    **device.to_dict(),
                    "grace": ctx.grace.describe(device, now),
                    "events": ctx.devices.events(device_id, limit=50),
                    "alerts": [a.to_dict() for a in ctx.alerts.list(device_id=device_id, limit=25)],
                    "findings": ctx.cve_repo.for_device(device_id),
                    "credentials": ctx.cve_repo.credentials_for_device(device_id),
                    "model": next(
                        (m for m in ctx.anomaly.summary() if m["device_id"] == device_id), None
                    ),
                    "traffic": _device_traffic(ctx, device_id, now),
                    "live": ctx.traffic.device(device_id, now),
                    "is_appliance": device_id in ctx.appliance_ids,
                    "scan_permission": ctx.scan_permissions.describe(device, now),
                },
                g.mode,
                _DEVICE_KEYS,
            )
        )

    @_route("/api/v1/devices/<device_id>", "PATCH")
    def edit_device(device_id: str):
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return _error("bad_request", "Send a JSON object", 400)
        try:
            edit = _parse_device_edit(body)
        except ValueError as exc:
            return _error("bad_request", str(exc), 400)
        try:
            device = ctx.discovery.edit_device(device_id, now=ctx.clock.now(), **edit)
        except KeyError:
            return _error("not_found", "No such device", 404)
        return _ok(
            {"ok": True, "device": _filter_for_mode(device.to_dict(), g.mode, _DEVICE_KEYS)}
        )

    @post("/api/v1/devices/<device_id>/verify")
    def verify_device(device_id: str):
        body = _sent()
        try:
            device = ctx.discovery.verify_device(
                device_id, trusted=_as_bool(body.get("trusted"), True)
            )
        except KeyError:
            return _error("not_found", "No such device", 404)
        return _ok(
            {"ok": True, "device": _filter_for_mode(device.to_dict(), g.mode, _DEVICE_KEYS)}
        )

    @get("/api/v1/devices/queue")
    def verification_queue():
        return _ok(
            _filter_for_mode(
                ctx.discovery.verification_queue(ctx.clock.now()), g.mode, _DEVICE_KEYS
            )
        )

    # --------------------------------------------------------------- alerts
    @get("/api/v1/alerts")
    def alerts():
        try:
            limit = _int_arg("limit", 50, hi=500)
        except (TypeError, ValueError) as exc:
            return _bad_request(str(exc))
        severity = request.args.get("severity")
        try:
            statuses = _status_filter(request.args.get("status", "all"))
        except ValueError as exc:
            return _bad_request(str(exc))
        payload = [
            # can_mute lets Home mode offer a mute without seeing the rule id.
            {**a.to_dict(), "can_mute": bool(a.rule_id)}
            for a in ctx.alerts.list(limit=limit, severity=severity, statuses=statuses)
        ]
        return _ok(_filter_for_mode(payload, g.mode))

    @post("/api/v1/alerts/<alert_id>/acknowledge")
    def acknowledge(alert_id: str):
        if ctx.alerts.get(alert_id) is None:
            return _error("not_found", "No such alert", 404)
        ctx.alerts.acknowledge(
            alert_id, _as_bool(_sent().get("value"), True),
            actor=g.session.username, ts=ctx.clock.now(),
        )
        _publish_alert(alert_id)
        return _ok({"ok": True})

    @post("/api/v1/alerts/<alert_id>/status")
    def alert_status(alert_id: str):
        """Acknowledge, resolve, dismiss or reopen an alert; optionally mute its kind."""
        alert = ctx.alerts.get(alert_id)
        if alert is None:
            return _error("not_found", "No such alert", 404)
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return _bad_request("Send a JSON object")
        try:
            change = _parse_alert_status(body)
        except ValueError as exc:
            return _bad_request(str(exc))
        now = ctx.clock.now()
        actor = g.session.username
        mute = None
        if change["mute_hours"]:
            if not alert.rule_id:
                return _bad_request("This alert has no rule to mute")
            mute = ctx.alert_mutes.add(
                source=alert.source, rule_id=alert.rule_id, device_id=alert.device_id,
                created_ts=now, expires_ts=now + change["mute_hours"] * 3600,
                created_by=actor, reason=change["note"] or "", from_alert_id=alert_id,
                title=alert.title, device_name=alert.device_name,
            )
        detail = f"muted for {change['mute_hours']} h" if mute else ""
        ctx.alerts.set_status(
            alert_id, change["status"], actor=actor, note=change["note"], ts=now, detail=detail
        )
        updated = _publish_alert(alert_id)
        return _ok(
            {
                "ok": True,
                "alert": _filter_for_mode(updated.to_dict() if updated else {}, g.mode),
                "mute": _filter_for_mode(mute, g.mode, _DEVICE_KEYS) if mute else None,
            }
        )

    @get("/api/v1/alerts/<alert_id>/history")
    def alert_history(alert_id: str):
        if ctx.alerts.get(alert_id) is None:
            return _error("not_found", "No such alert", 404)
        return _ok(_filter_for_mode(ctx.alerts.history(alert_id), g.mode))

    @get("/api/v1/alerts/mutes")
    def alert_mutes():
        return _ok(_filter_for_mode(ctx.alert_mutes.active(ctx.clock.now()), g.mode, _DEVICE_KEYS))

    @_route("/api/v1/alerts/mutes/<mute_id>", "DELETE")
    def lift_alert_mute(mute_id: str):
        if not ctx.alert_mutes.lift(mute_id, actor=g.session.username, ts=ctx.clock.now()):
            return _error("not_found", "No such active mute", 404)
        return _ok({"ok": True})

    def _publish_alert(alert_id: str):
        updated = ctx.alerts.get(alert_id)
        if updated is not None:
            ctx.bus.publish(EV_ALERT_UPDATED, updated.to_dict())
        return updated

    @get("/api/v1/alerts/summary")
    def alert_summary():
        return _ok({**ctx.alert_summary(), "pending_translation": len(ctx.alerts.pending_translation(50))})

    # --------------------------------------------------------------- remediation
    @get("/api/v1/remediation/actions")
    def remediation_actions():
        return _ok(ctx.remediation.describe_availability())

    def _named(rows: list[dict[str, Any]]) -> Any:
        """Remediation records with the device's name; Home mode has no other way to tell them apart."""
        names = {d.device_id: d.display_name for d in ctx.devices.list(limit=5000)}
        return _filter_for_mode([{**row, "device_name": names.get(row["device_id"])} for row in rows], g.mode)

    def _target_of(action: str, device_id: Any) -> str:
        """The address of a device named by its id, for a caller that was never shown it (Home mode)."""
        device = ctx.devices.get(device_id) if isinstance(device_id, str) else None
        if device is None:
            return ""
        return (device.mac if action == "block_mac" else device.ip if action in ("block_ip", "rate_limit") else "") or ""

    @get("/api/v1/remediation/pending")
    def remediation_pending():
        # Without the token: only the caller who made the request was given it.
        return _ok(_named([
            {k: v for k, v in action.to_dict().items() if k != "confirm_token"}
            for action in ctx.remediation.pending_actions()
        ]))

    def _wording(message: str) -> str:
        """Refusals name the address, which Home mode is never shown."""
        return message if g.mode == "pro" else plain_text(message)

    @post("/api/v1/remediation/request")
    @limit(LIMIT_REMEDIATION)
    def remediation_request():
        try:
            body = _json_object()
        except ValueError as exc:
            return _bad_request(str(exc))
        try:
            action = ctx.remediation.request(
                action=str(body.get("action", "")),
                target=str(body["target"]) if "target" in body
                else _target_of(str(body.get("action", "")), body.get("device_id")),
                actor=g.session.username,
                device_id=body.get("device_id"),
                alert_id=body.get("alert_id"),
                params=body.get("params"),
                session=g.session.session_id,
            )
        except ProtectedTarget as exc:
            return _error("protected_target", _wording(str(exc)), 400)
        except (InvalidTarget, RemediationError) as exc:
            return _error("invalid_target", _wording(str(exc)), 400)
        # The token is returned once, to this authenticated caller only.
        return _ok(
            _filter_for_mode({
                "action_id": action.action_id,
                "confirm_token": action.confirm_token,
                "expires_in_s": ctx.remediation.pending_ttl_s,
                "action": action.action,
                "target": action.target,
                "warning": "The action is not applied until it is confirmed.",
            }, g.mode),
            201,
        )

    @post("/api/v1/remediation/confirm")
    @limit(LIMIT_REMEDIATION)
    def remediation_confirm():
        try:
            body = _json_object()
        except ValueError as exc:
            return _bad_request(str(exc))
        try:
            result = ctx.remediation.confirm(
                str(body.get("action_id", "")),
                str(body.get("confirm_token", "")),
                actor=g.session.username,
                session=g.session.session_id,
            )
        except ConfirmationRequired as exc:
            return _error("confirmation_required", _wording(str(exc)), 409)
        except ProtectedTarget as exc:
            return _error("protected_target", _wording(str(exc)), 400)
        except RemediationError as exc:
            return _error("remediation_failed", _wording(str(exc)), 400)
        if not result.get("ok"):
            return _error("remediation_failed", _wording(str(result.get("error", "action failed"))), 409)
        return _ok(result if g.mode == "pro" else _filter_for_mode(_plain_json(result), g.mode))

    @post("/api/v1/remediation/rollback")
    @limit(LIMIT_REMEDIATION)
    def remediation_rollback():
        try:
            body = _json_object()
        except ValueError as exc:
            return _bad_request(str(exc))
        try:
            result = ctx.remediation.rollback(str(body.get("action_id", "")), actor=g.session.username)
        except ConfirmationRequired as exc:
            return _error("confirmation_required", _wording(str(exc)), 409)
        except RemediationError as exc:
            return _error("remediation_failed", _wording(str(exc)), 400)
        if not result.get("ok"):
            return _error("remediation_failed", _wording(str(result.get("error", "rollback failed"))), 409)
        return _ok(result if g.mode == "pro" else _filter_for_mode(_plain_json(result), g.mode))

    @get("/api/v1/remediation/history")
    def remediation_history():
        try:
            limit = _int_arg("limit", 100, hi=1000)
        except (TypeError, ValueError) as exc:
            return _bad_request(str(exc))
        return _ok(_named(ctx.remediation.history(limit=limit)))

    @get("/api/v1/remediation/audit-verify")
    def remediation_audit():
        return _ok(ctx.remediation.verify_audit())

    # --------------------------------------------------------------- onboarding
    @get("/api/v1/onboarding/state")
    def onboarding_state():
        state = ctx.consent.setup()
        consent = ctx.consent.describe()
        wording = {"requires_consent": True, "consent_text": CONSENT_TEXT}
        if g.session is None:
            # Pre-login callers get only what the wizard needs to render. Topology
            # warnings and step lists stay behind authentication.
            return _ok({"consent": consent["consent"], "completed": bool(state.get("completed")), **wording})
        return _ok(
            {
                **_without_grant(state),
                **consent,
                "consent_wording": CONSENT_VERSION,
                **wording,
                "consent_details": list(CONSENT_DETAILS_PRO if g.mode == "pro" else CONSENT_DETAILS),
                "monitoring_allowed": ctx.monitoring_allowed(),
                "steps": ["consent", "account", "network", "review"],
                "topology": ctx.settings.topology,
                "warnings": _onboarding_warnings(ctx),
            }
        )

    @post("/api/v1/onboarding/consent")
    def onboarding_consent():
        body = request.get_json(silent=True)
        if not isinstance(body, dict) or body.get("accepted") is not True:
            # FR-29 / T-OB-01: monitoring never starts without this.
            return _error("consent_required", "Ownership consent is required to monitor a network", 403)
        try:
            ctx.give_consent(actor=g.session.username)
        except STORE_ERRORS:
            log.exception("consent could not be stored")
            return _error("not_stored", "Consent could not be stored, so SentryPi does not monitor. Check the "
                          "disk of this SentryPi and try again", 500)
        return _ok({"ok": True, "state": ctx.consent.describe()})

    @post("/api/v1/onboarding/consent/withdraw")
    def onboarding_consent_withdraw():
        """Stop monitoring and scanning, and end every permission to scan a device. What was recorded stays.

        ``still_capturing`` names programs outside SentryPi, such as Suricata, that go on running;
        ``not_stopped`` names parts of SentryPi that did not stop when they were told to.
        """
        try:
            changed = ctx.withdraw_consent(actor=g.session.username)
        except NotStored as exc:
            return _error("not_stored", "SentryPi has stopped monitoring. The database could not record that consent "
                          "was withdrawn; SentryPi keeps trying. " + (
                              "A restart does not bring monitoring back" if exc.survives_restart else
                              "Nothing could be stored, so a restart might find the earlier answer: do not restart "
                              "SentryPi before the warning about this is gone"), 500)
        if not changed:
            return _error("not_given", "There is no consent to withdraw: SentryPi is not monitoring", 409)
        return _ok({"ok": True, "state": ctx.consent.describe(), "still_capturing": ctx.engines_capturing(),
                    "not_stopped": list(ctx.not_stopped)})

    @post("/api/v1/onboarding/complete")
    def onboarding_complete():
        if not ctx.consent_given():
            return _error("consent_required", "Consent must be recorded first", 403)
        body = _sent()
        mode = str(body.get("mode", "layman"))
        try:
            auth.set_mode(g.session, mode)
        except AuthError as exc:
            return _error(exc.code, exc.message, exc.status)
        ctx.bus.publish(EV_SESSION, {})
        with ctx.db.transaction():  # the consent is stored in the same place, and may be withdrawn right now
            state = {**ctx.consent.setup(), "completed": True,
                     "completed_at": ctx.clock.now(), "default_mode": mode}
            ctx.settings_repo.set("onboarding", state)
        return _ok({"ok": True, "state": _without_grant(state), "mode": mode})

    # --------------------------------------------------------------- misc ops
    @get("/api/v1/bridge")
    def bridge_status():
        status = ctx.bridge.status()
        return _ok(status if g.mode == "pro" else _filter_for_mode(_plain_json(home_status(status)), g.mode))

    def _switch_bridge(on: bool):
        """Every device behind an inline appliance loses its connection for a moment, or for good."""
        if ctx.settings.topology == "passive":
            return _error("unavailable", "SentryPi is placed passively and does not bridge traffic" if on
                          else "SentryPi is placed passively and has no bridge", 409)
        try:
            body = _json_object({"confirm"})
        except ValueError as exc:
            return _bad_request(str(exc))
        if body.get("confirm") is not True:
            return _error("confirmation_required", "This changes how the whole network is connected. "
                          'Send {"confirm": true} to go on', 409)
        try:
            report, error = ctx.switch_bridge(on, actor=g.session.username)
        except OperationBusy as exc:
            return _error("busy", str(exc), 409)
        if report is not None:
            return _ok(report.to_dict())
        if error is not None:
            return _error("bridge_failed", f"The bridge could not be removed: {error}", 409)
        return _ok({"ok": True, "state": ctx.bridge.state.value})

    @post("/api/v1/bridge/activate")
    @limit(LIMIT_REMEDIATION)
    def bridge_activate():
        return _switch_bridge(True)

    @post("/api/v1/bridge/deactivate")
    @limit(LIMIT_REMEDIATION)
    def bridge_deactivate():
        return _switch_bridge(False)

    @get("/api/v1/feeds")
    def feeds():
        return _ok(ctx.feeds.summary())

    @post("/api/v1/feeds/refresh")
    @limit(LIMIT_REMEDIATION)
    def feeds_refresh():
        reports = [r.to_dict() for r in ctx.refresh_feeds(actor=g.session.username)]
        return _ok({"refreshed": reports, "loaded": ctx.rules.available_blocklists()})

    @post("/api/v1/scan/run")
    @limit(LIMIT_REMEDIATION)
    def scan_run():
        try:
            body = _json_object({"device_id"})
            if "device_id" in body and not (isinstance(body["device_id"], str) and body["device_id"]):
                raise ValueError("device_id must be a device's id; leave it out to scan every device")
        except ValueError as exc:
            return _bad_request(str(exc))
        blocked = ctx.scan_blocked_reason()
        if blocked:
            ctx.record_operation("vulnerability_scan", "refused", actor=g.session.username, error=blocked)
            return _error("consent_required", blocked, 403)
        targets = ctx.devices.list(limit=5000)
        if "device_id" in body:
            targets = [d for d in targets if d.device_id == body["device_id"]]
            if not targets:
                return _error("not_found", "No such device", 404)
        # Consent to monitoring is not a permission to scan. With several devices, those without
        # one are refused one by one, and the answer says so for each.
        refusals = [ctx.scan_permissions.refusal(d, ctx.clock.now()) for d in targets]
        if targets and all(refusals):
            why = f"SentryPi may not check this device: {refusals[0]}" if len(targets) == 1 else (
                "None of these devices may be checked. Give permission for each device first")
            ctx.record_operation("vulnerability_scan", "refused", actor=g.session.username, error=why,
                                 device_id=targets[0].device_id if len(targets) == 1 else None)
            return _error("scan_permission_required", why, 403)
        try:
            found = ctx.run_scan(targets, actor=g.session.username)
        except OperationBusy as exc:
            return _error("busy", str(exc), 409)
        except OperationRefused as exc:
            return _error("consent_required", str(exc), 403)
        reports = []
        for report in found:
            reports.append(
                {
                    "device_id": report.device_id,
                    "status": report.status,
                    "scanned": report.scanned,
                    "skipped_reason": report.skipped_reason,
                    "ports": report.ports,
                    "findings": [f.to_dict() for f in report.findings],
                    "cve_error": report.cve_error,
                    "duration_s": report.duration_s,
                }
            )
        return _ok(_filter_for_mode({"reports": reports, "cve": ctx.scanner.cve.stats()}, g.mode, _SCAN_KEYS))

    # --------------------------------------------------------------- permission to scan one device
    @get("/api/v1/scan/permissions")
    def scan_permissions():
        """Which devices may be checked actively, by whose permission and until when."""
        now = ctx.clock.now()
        devices = [{"device_id": d.device_id, "device_name": d.display_name, **ctx.scan_permissions.describe(d, now)}
                   for d in ctx.devices.list(limit=5000)]
        return _ok(_filter_for_mode(
            {"text": PERMISSION_TEXT, "details": list(PERMISSION_DETAILS), "default_days": DEFAULT_DAYS,
             "max_days": MAX_DAYS, "devices": devices}, g.mode, _SCAN_KEYS))

    @post("/api/v1/devices/<device_id>/scan-permission")
    @limit(LIMIT_REMEDIATION)
    def scan_permission_give(device_id: str):
        """Permit active scans of one device for a limited time. It starts no scan."""
        device = ctx.devices.get(device_id)
        if device is None:
            return _error("not_found", "No such device", 404)
        try:
            body = _json_object({"accepted", "days", "nightly"})
            if body.get("accepted") is not True:
                return _error("permission_required", 'Send {"accepted": true} to give this permission', 403)
            permission = ctx.allow_scans(device, actor=g.session.username, days=body.get("days", DEFAULT_DAYS),
                                         nightly=body.get("nightly", False))
        except ValueError as exc:
            return _bad_request(str(exc))
        except OperationRefused as exc:
            return _error("scan_refused", str(exc), 409)
        except STORE_ERRORS:
            log.exception("a permission to scan could not be stored")
            return _error("not_stored", "The permission could not be stored, so it does not count", 500)
        return _ok({"ok": True, "scan_permission": permission}, 201)

    @post("/api/v1/devices/<device_id>/scan-permission/withdraw")
    def scan_permission_withdraw(device_id: str):
        """End the permission for one device. A scan of it that is running is cancelled."""
        try:
            changed = ctx.scan_permissions.withdraw(device_id, actor=g.session.username, now=ctx.clock.now())
        except STORE_ERRORS:
            log.exception("the end of a permission to scan could not be stored")
            return _error("not_stored", "The permission has ended, but that could not be stored; SentryPi keeps "
                          "trying. " + ("A restart does not bring it back" if
                                        ctx.scan_permissions.survives_restart(device_id) else
                                        "A restart before that might bring it back"), 500)
        if not changed:
            return _error("not_given", "There is no permission for this device", 409)
        return _ok({"ok": True})

    # --------------------------------------------------------------- port scans (M06)
    @post("/api/v1/devices/<device_id>/portscan")
    @limit(LIMIT_REMEDIATION)
    def portscan_request(device_id: str):
        """Ask to port-scan one device; returns a token to confirm."""
        device = ctx.devices.get(device_id)
        if device is None:
            return _error("not_found", "No such device", 404)
        try:
            body = _json_object({"ports"})  # what cannot be read must not become "the usual ports"
            ports = _parse_ports(body.get("ports"))
        except ValueError as exc:
            return _bad_request(str(exc))
        try:
            run = ctx.port_scans.request(
                device, ports, actor=g.session.username, session=g.session.session_id
            )
        except PortScanRefused as exc:
            return _error("scan_refused", str(exc), 409)
        return _ok(_filter_for_mode(run, g.mode, _SCAN_KEYS), 201)

    @post("/api/v1/portscans/<scan_id>/confirm")
    @limit(LIMIT_REMEDIATION)
    def portscan_confirm(scan_id: str):
        """Confirm a requested port scan; it runs in the background."""
        body = _sent()
        try:
            run = ctx.port_scans.confirm(
                scan_id, str(body.get("confirm_token", "")), actor=g.session.username,
                session=g.session.session_id,
            )
        except PortScanRefused as exc:
            return _error("scan_refused", str(exc), 409)
        return _ok(_filter_for_mode(run, g.mode, _SCAN_KEYS), 202)

    @get("/api/v1/portscans/<scan_id>")
    def portscan_status(scan_id: str):
        """Progress and result of one port scan."""
        run = ctx.port_scans.get(scan_id)
        if run is None:
            return _error("not_found", "No such scan", 404)
        return _ok(_filter_for_mode(run, g.mode, _SCAN_KEYS))

    @get("/api/v1/portscans")
    def portscan_list():
        """Recent port scans, newest first."""
        return _ok(_filter_for_mode(ctx.port_scans.recent(), g.mode, _SCAN_KEYS))

    # --------------------------------------------------------------- backups
    @get("/api/v1/backups")
    def backups_list():
        """Backups on disk, newest first, and the daily schedule."""
        service = ctx.backups
        return _ok(
            {
                "available": service is not None,
                "encrypted": bool(service and service.encryption_key),
                "retention_days": ctx.settings.backup_retention_days,
                "schedule": {
                    "enabled": ctx.settings.backup_schedule_on,
                    "hour": ctx.settings.backup_hour,
                    "job": ctx.backup_job.report(),
                    "last": ctx.last_scheduled_backup,
                },
                "backups": [_backup_view(m) for m in service.list_backups()] if service else [],
            }
        )

    @post("/api/v1/backups")
    @limit(LIMIT_REMEDIATION)
    def backups_create():
        """Take a backup of the database now."""
        if ctx.backups is None:
            return _error("unavailable", "Backups need a database on disk", 409)
        raw_notes = _sent().get("notes")
        try:
            notes = _clean_text(raw_notes, "notes", 200) if raw_notes is not None else ""
        except ValueError as exc:
            return _bad_request(str(exc))
        result = ctx.backups.create_backup(notes=notes or f"manual backup by {g.session.username}")
        if not result.success or result.metadata is None:
            ctx.record_operation("backup", "failed", actor=g.session.username, error=result.error)
            return _error("backup_failed", result.error or "backup failed", 500)
        ctx.record_operation("backup", "completed", actor=g.session.username, result=result.metadata.backup_id)
        return _ok(_backup_view(result.metadata), 201)

    @post("/api/v1/backups/<backup_id>/verify")
    def backups_verify(backup_id: str):
        """Check a backup's checksum, schema and audit chain."""
        metadata = ctx.backups.get(backup_id) if ctx.backups else None
        if metadata is None or ctx.backups is None:
            return _error("not_found", "No such backup", 404)
        ok, errors = ctx.backups.verify_backup(metadata)
        return _ok({"ok": ok, "errors": errors, "backup": _backup_view(metadata)})

    @post("/api/v1/backups/<backup_id>/restore")
    @limit(LIMIT_REMEDIATION)
    def backups_restore(backup_id: str):
        """Check a backup, or with confirm and the password, restore it.

        A safety backup of the current database is taken before anything is replaced.
        """
        metadata = ctx.backups.get(backup_id) if ctx.backups else None
        if metadata is None or ctx.backups is None:
            return _error("not_found", "No such backup", 404)
        body = _sent()
        if not _as_bool(body.get("confirm"), False):
            preview = ctx.backups.restore(metadata, confirm=False)
            return _ok(
                {
                    "ok": preview.pending_confirmation,
                    "pending_confirmation": preview.pending_confirmation,
                    "error": None if preview.pending_confirmation else preview.error,
                    "backup": _backup_view(metadata),
                }
            )
        try:
            auth.verify_password(g.session, str(body.get("password", "")))
        except AuthError as exc:
            return _error(exc.code, exc.message, exc.status)
        try:
            result = ctx.restore_backup(
                backup_id, actor=g.session.username, session=g.session.session_id)
        except BackupError as exc:
            return _error("restore_failed", str(exc), 409)
        if not result.success:
            return _error("restore_failed", result.error or "restore failed", 409)
        return _ok(
            {
                "ok": True,
                "backup": _backup_view(metadata),
                "safety_backup": _backup_view(result.pre_restore_backup) if result.pre_restore_backup else None,
                "warnings": result.warnings,
                "note": "Everybody else was signed out. You may need to sign in again too.",
            }
        )

    # --------------------------------------------------------------- threat intel
    @get("/api/v1/threatintel/status")
    def threatintel_status():
        """Threat-intelligence providers, lookup counts and daily budget."""
        return _ok(ctx.threat_enricher.status())

    @get("/api/v1/threatintel/lookup/<ip>")
    @limit(LIMIT_REMEDIATION)
    def threatintel_lookup(ip: str):
        """Reputation of one public address (cached for a day)."""
        if not is_public_ip(ip):
            return _bad_request("Only public internet addresses can be looked up")
        if not ctx.threat_enricher.enabled:
            return _error("unavailable", "No threat-intelligence provider is configured", 409)
        return _ok({"ip": ip, "reputation": ctx.threat_enricher.lookup(ip)})

    @get("/api/v1/map")
    def network_map():
        """Outbound destinations by country, from local GeoIP data only (12.1/12.2)."""
        names = {d.device_id: d.display_name for d in ctx.devices.list(limit=5000)}
        payload = build_map(
            ctx.destinations.snapshot(), ctx.geoip.country_local, mode=g.mode,
            source=ctx.geoip.local_source(), device_names=names,
        )
        return _ok(payload)

    @get("/api/v1/geoip/<ip>")
    def geoip(ip: str):
        return _ok(ctx.geoip.lookup(ip))

    @get("/api/v1/ota/history")
    def ota_history():
        return _ok(ctx.ota_repo.history())

    @post("/api/v1/settings/mode")
    def set_mode():
        mode = str(_sent().get("mode", ""))
        try:
            applied = auth.set_mode(g.session, mode)
        except AuthError as exc:
            return _error(exc.code, exc.message, exc.status)
        ctx.bus.publish(EV_SESSION, {})
        return _ok({"mode": applied, "applies_to": "this session"})

    @post("/api/v1/settings/llm")
    def set_llm():
        body = _sent()
        ctx.llm.set_enabled(_as_bool(body.get("enabled"), True))
        return _ok({"enabled": ctx.llm.enabled, "note": "templates are always available"})

    @get("/api/v1/diagnostics")
    def diagnostics():
        payload = _diagnostics(ctx)
        return _ok(payload if g.mode == "pro" else _filter_for_mode(_plain_json(home_status(payload)), g.mode))

    flask_app.register_blueprint(bp)


# ---------------------------------------------------------------------------
def _device_traffic(ctx: Any, device_id: str, now: float, hours: int = 24) -> dict[str, Any]:
    """Bucketed traffic for the dashboard chart."""
    series = ctx.metrics.hourly_traffic(now - hours * 3600, device_id).get(device_id, [])
    return {"series": series, "contaminated_pct": round(ctx.metrics.contaminated_fraction(device_id) * 100, 2)}


def _without_grant(state: dict[str, Any]) -> dict[str, Any]:
    """The stored setup without the number that ties the consent to its permit."""
    return {key: value for key, value in state.items() if key != "consent_grant"}


def _onboarding_warnings(ctx: Any) -> list[dict[str, str]]:
    """OQ-01/OQ-02/OQ-04 surfaced in the UI instead of only in the report."""
    warnings = []
    consent = ctx.consent_state()
    if consent["problem"]:
        warnings.append({"id": "CONSENT", "level": "critical", "title": "Consent could not be stored or read",
                         "detail": consent["problem"]})
    if ctx.settings.topology == "behind_router":
        warnings.append(
            {
                "id": "OQ-01",
                "level": "warning",
                "title": "Placement limits per-device attribution",
                "detail": (
                    "Between the modem and the router, the appliance sees one NAT'd address "
                    "for every device. Per-device rules and behaviour learning need the "
                    "appliance downstream of the router, or the router in bridge/AP mode."
                ),
            }
        )
    if ctx.settings.topology == "passive":
        warnings.append(
            {
                "id": "PASSIVE",
                "level": "info",
                "title": "Listening only",
                "detail": (
                    "SentryPi watches this network without sitting in the traffic's path. It "
                    "detects and alerts, but blocking has to be done on your router."
                ),
            }
        )
    else:
        warnings.append(
            {
                "id": "OQ-02",
                "level": "info",
                "title": "A powered-off appliance is not bypassed",
                "detail": (
                    "If the appliance loses power, traffic does not flow through it. Keep a "
                    "way to reconnect the router directly until a hardware bypass is fitted."
                ),
            }
        )
    if ctx.capture_status()["simulated"]:
        warnings.append(
            {
                "id": "SIM",
                "level": "critical",
                "title": "Simulated data",
                "detail": (
                    "Everything shown here comes from a scripted scenario, not from your network. "
                    "Set SENTRYPI_HAL=real to watch real traffic."
                ),
            }
        )
    else:
        warnings.append(
            {
                "id": "IPV6",
                "level": "info",
                "title": "IPv6 is counted, not analysed",
                "detail": (
                    "SentryPi reads IPv4 and ARP. If your devices also use IPv6, what they do there "
                    "raises no alert. The System page shows how much of it was seen."
                ),
            }
        )
    return warnings


def _diagnostics(ctx: Any) -> dict[str, Any]:
    """``python -m sentrypi.diag`` in JSON form (file 04 §6 step 5)."""
    import platform
    import sys

    counts = ctx.db.table_counts()
    return {
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "release": dict(ctx.release),
        "settings": {
            "env": ctx.settings.env,
            "hal": ctx.hal.mode,
            "topology": ctx.settings.topology,
            "cache": ctx.cache.backend_name(),
            "llm_mode": ctx.settings.llm_mode,
        },
        "storage": {
            "db_path": str(ctx.settings.db_path),
            "schema_version": ctx.schema_version,
            "journal_mode": ctx.db.journal_mode(),
            "integrity_ok": ctx.db.integrity_check(),
            "counts": counts,
        },
        "detection": {
            "rules": len(ctx.rules.specs),
            "rules_inert": ctx.rules.skipped,
            "blocklists": ctx.rules.available_blocklists(),
            "observations_by_kind": ctx.aggregator.counters(),
        },
        "anomaly": ctx.anomaly.summary(),
        "schedule": {
            "feeds_auto_refresh": ctx.settings.feeds_auto_refresh_on,
            "feed_refresh": ctx.feed_job.report(),
            "scan_schedule": ctx.settings.scan_schedule_on,
            "scan_hour": ctx.scan_scheduler.hour,
            "nightly_scan": ctx.scan_job.report(),
            "last_scheduled_scan": ctx.last_scheduled_scan,
            "backup_schedule": ctx.settings.backup_schedule_on,
            "backup_hour": ctx.settings.backup_hour,
            "daily_backup": ctx.backup_job.report(),
            "last_scheduled_backup": ctx.last_scheduled_backup,
        },
        "threat_intel": ctx.threat_enricher.status(),
        "audit_chain": ctx.remediation.verify_audit(),
        "llm": ctx.llm.report(),
        "privacy": ctx.geoip.privacy_report(),
    }
