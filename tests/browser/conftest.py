"""A disposable appliance behind a real HTTP server, and a real browser to look at it.

Nothing between the browser and the application is mocked: requests, cookies and the event
stream travel over a loopback socket. Faults are made on the server's side of that socket
(:meth:`Box.fail`, :meth:`Box.stop`), so the page meets a real 503, a real broken connection
and a real server that is gone. The appliance runs on mock hardware with a temporary database.

Run with ``pytest -m browser``; needs Playwright, and Chrome from ``CHROME_PATH`` or the system.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import socket
import threading
import time
from collections import Counter
from pathlib import Path

import pytest
from werkzeug.serving import make_server

from sentrypi.core.models import Alert, Device, DeviceClass, Severity, TrustState
from sentrypi.services.onboarding.consent import CONSENT_VERSION

PASSWORD = "Browser-Password-12345"  # noqa: S105 - a throwaway account
MARKER_DIR = Path(__file__).parent


def pytest_collection_modifyitems(items):
    for item in items:
        if MARKER_DIR in Path(item.path).parents:
            item.add_marker(pytest.mark.browser)


class Box:
    """One appliance: the application, its server and the faults it is told to have."""

    def __init__(self, app, host="127.0.0.1"):
        self.app, self.ctx, self.auth = app, app.extensions["sentrypi"], app.extensions["sentrypi"].auth
        self.host, self.port, self.server = host, 0, None
        self.faults: list[dict] = []
        self.lost: str | None = None
        self.sockets: set[socket.socket] = set()
        self.requests: Counter = Counter()
        self.start()

    # -- the server
    def start(self):
        self.server = make_server(self.host, self.port, self._wsgi, threaded=True)
        self.port = self.server.server_port
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()

    def stop(self):
        """The appliance disappears: no new connections, and the open ones break."""
        if self.server is None:
            return
        self.server.shutdown()
        self.server.server_close()
        self.server = None
        self.cut_streams()

    def cut_streams(self):
        for sock in list(self.sockets):
            _break(sock)
        self.sockets.clear()

    @property
    def url(self):
        return f"http://{self.host}:{self.port}"

    def _wsgi(self, environ, start_response):
        method, path = environ["REQUEST_METHOD"], environ["PATH_INFO"]
        self.requests[f"{method} {path}"] += 1
        fault = next((f for f in self.faults if f["left"] and f["method"] in (method, "*")
                      and re.fullmatch(f["path"], path)), None)
        if fault:
            fault["left"] -= 1
            if fault["delay"]:
                time.sleep(fault["delay"])
            if fault["status"] == "drop":
                _break(environ["werkzeug.socket"])
                return []
            if fault["status"]:
                start_response(f"{fault['status']} Fault", [("Content-Type", "application/json")])
                return [json.dumps({"error": {"code": "fault", "message": "Something is wrong here"}}).encode()]
        if (method, path) == ("POST", self.lost):
            self.lost = None
            list(self.app(environ, lambda *_: None))  # carried out, but nobody hears of it
            _break(environ["werkzeug.socket"])
            return []
        if path == "/api/v1/events/stream":
            self.sockets.add(environ["werkzeug.socket"])
        return self.app(environ, start_response)

    def fail(self, path, status=503, *, method="GET", times=10_000, delay=0.0):
        """Answer ``path`` (a pattern) with ``status``; ``drop`` breaks the connection, None only waits."""
        self.faults.append({"path": path, "status": status, "method": method, "left": times, "delay": delay})

    def lose_answer(self, path):
        """Carry out the next POST to ``path`` and break the connection before the answer."""
        self.lost = path

    def heal(self):
        self.faults.clear()

    # -- what the application knows
    def mode(self, session_id=None):
        """What the server has for a session: the given one, or the newest."""
        return self.auth.mode_of(session_id or self.session_id, self.user_id)

    @property
    def session_id(self):
        return self.ctx.db.query_one("SELECT session_id FROM sessions ORDER BY created_ts DESC LIMIT 1")["session_id"]

    @property
    def user_id(self):
        return self.ctx.users.get_by_username("admin")["user_id"]

    def expire_sessions(self):
        self.ctx.db.execute("UPDATE sessions SET expires_ts = ?", (time.time() - 1,))

    def device(self, number=1, **changes):
        mac = f"aa:bb:cc:00:00:{number:02x}"
        now = self.ctx.clock.now()
        device = Device(**{"device_id": f"dev-{number}", "mac": mac, "ip": f"192.168.1.{number + 10}",
                           "hostname": f"device-{number}", "vendor": "Acme", "device_class": DeviceClass.UNKNOWN,
                           "trust": TrustState.VERIFIED, "first_seen": now - 9e5 + number, "last_seen": now, **changes})
        self.ctx.devices.upsert(device)
        return device

    def alert(self, number=1, *, publish=True, **changes):
        alert = Alert(**{"alert_id": f"al-{number}", "ts": self.ctx.clock.now() - 60 + number, "severity": Severity.HIGH,
                         "title": f"Alert number {number}", "source": "rules", "rule_id": "SR-04",
                         "description": "d", "dedup_key": f"k{number}", "translation_status": "done",
                         "mitre": ["T1571"], "evidence": {"dst_ip": "203.0.113.9", "dst_port": 4444}, **changes})
        self.ctx.alerts.insert(alert)
        if publish:
            self.ctx.bus.publish("alert.new", alert.to_dict())
            self.ctx.bus.publish("alert.summary", self.ctx.alert_summary())
        return alert

    def status_event(self, **changes):
        self.ctx.bus.publish("system.status", {
            "health": self.ctx.health.check(self.ctx.clock.now(), emit_alerts=False).reading,
            "capture": self.ctx.capture_status(), "self_protection": {}, **changes})


def _break(sock):
    with contextlib.suppress(OSError):
        sock.shutdown(socket.SHUT_RDWR)


@pytest.fixture
def box(settings, monkeypatch):
    from sentrypi.api import routes
    from sentrypi.app import create_app
    from sentrypi.sim import runner

    # The tests move the clock and make the events; the scenario would add its own.
    monkeypatch.setattr(runner.ScenarioRunner, "start", lambda self: None)
    monkeypatch.setattr(routes, "LIMIT_LOGIN", "1000 per minute")
    app = create_app(settings, initial_password=PASSWORD, notify=False, simulate=True)
    box = Box(app)
    box.ctx.db.execute("UPDATE users SET must_change = 0")
    box.ctx.settings_repo.set("onboarding", {"consent": True, "consent_version": CONSENT_VERSION, "completed": True,
                                             "consent_grant": "g"})
    box.ctx.permits.write("monitoring", "g")
    yield box
    box.stop()
    box.ctx.stop()


@pytest.fixture(scope="session")
def chrome():
    playwright = pytest.importorskip("playwright.sync_api")
    path = os.environ.get("CHROME_PATH") or next(
        (p for p in (shutil.which("google-chrome"), shutil.which("chromium"), "/opt/pw-browsers/chromium")
         if p and Path(p).exists()), None)
    with playwright.sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=path, headless=True)
        yield browser
        browser.close()


@pytest.fixture
def context(chrome):
    context = chrome.new_context(viewport={"width": 1366, "height": 900})
    context.set_default_timeout(8000)
    yield context
    context.close()


class Console:
    """One tab: the page, and what went wrong in it."""

    def __init__(self, box, context):
        self.box, self.page, self.errors = box, context.new_page(), []
        self.page.on("pageerror", lambda e: self.errors.append(str(e)))
        self.page.on("console", lambda m: self.errors.append(m.text)
                     if "Content Security Policy" in m.text or "SentryPi console:" in m.text else None)

    def open(self):
        self.page.goto(f"{self.box.url}/console")
        return self

    def sign_in(self):
        self.page.wait_for_selector("#login-view:not([hidden])")
        self.page.fill("#login-form input[name=password]", PASSWORD)
        self.page.click("#login-form button[type=submit]")
        return self.ready()

    def ready(self):
        self.page.wait_for_selector("#app:not([hidden])")
        self.page.wait_for_selector("#device-grid[data-ready]", state="attached")
        self.page.wait_for_function("() => streamLive")
        return self

    def choose(self, mode):
        self.page.click(f".mode-toggle [data-mode={mode}]")

    def shown_mode(self):
        return self.page.evaluate("document.body.dataset.mode")

    def session_id(self):
        return self.page.evaluate("fetch('/api/v1/auth/session').then((r) => r.json()).then((s) => s.session_id)")

    def text(self, selector="#app"):
        return self.page.locator(selector).inner_text()

    def until(self, expression, timeout=8000):
        """Wait until a JavaScript expression is true in the page."""
        self.page.wait_for_function(f"() => {expression}", timeout=timeout)


def _tabs(box, context):
    tabs = []

    def new(mode=None):
        console = Console(box, context).open()
        console = console.sign_in() if not tabs else console.ready()
        tabs.append(console)
        if mode and console.shown_mode() != mode:
            console.choose(mode)
            console.until(f"document.body.dataset.mode === '{mode}' && !document.querySelector('.mode-toggle [aria-busy]')")
            deadline = time.time() + 5
            while box.mode(console.session_id()) != mode and time.time() < deadline:
                time.sleep(0.02)
        return console

    yield new
    errors = [e for t in tabs for e in t.errors]
    assert errors == [], "errors in the page"


@pytest.fixture
def tab(box, context):
    """Opens signed-in tabs of one browser: the first signs in, the rest share its cookie."""
    yield from _tabs(box, context)


@pytest.fixture
def other_tab(box, chrome):
    """The same for a second browser, with cookies of its own: the same user, another session."""
    context = chrome.new_context(viewport={"width": 1366, "height": 900})
    context.set_default_timeout(8000)
    yield from _tabs(box, context)
    context.close()
