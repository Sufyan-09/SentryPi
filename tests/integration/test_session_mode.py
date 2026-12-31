"""OBS-16C-02: the display mode belongs to an authenticated session, and permits nothing."""
from __future__ import annotations

import pytest

from sentrypi.services.onboarding.consent import CONSENT_VERSION

PASSWORD = "Session-Password-12345"  # noqa: S105


@pytest.fixture
def app(settings):
    from sentrypi.app import create_app

    app = create_app(settings, initial_password=PASSWORD, notify=False, simulate=False)
    ctx = app.extensions["sentrypi"]
    ctx.db.execute("UPDATE users SET must_change = 0")
    yield app
    ctx.stop()


@pytest.fixture
def ctx(app):
    return app.extensions["sentrypi"]


class Browser:
    def __init__(self, app):
        self.client = app.test_client()

    def sign_in(self):
        answer = self.client.post("/api/v1/auth/login", json={"username": "admin", "password": PASSWORD})
        assert answer.status_code == 200
        self.csrf = answer.get_json()["csrf_token"]
        return answer.get_json()["session"]

    def post(self, path, body=None):
        return self.client.post(path, json=body or {}, headers={"X-CSRF-Token": self.csrf})

    def choose(self, mode):
        return self.post("/api/v1/settings/mode", {"mode": mode})

    @property
    def session(self):
        return self.client.get("/api/v1/auth/session").get_json()


@pytest.fixture
def browsers(app):
    pair = Browser(app), Browser(app)
    for browser in pair:
        browser.sign_in()
    return pair


def test_sessions_of_one_user_are_independent(browsers):
    a, b = browsers
    assert a.choose("pro").get_json() == {"mode": "pro", "applies_to": "this session"}
    assert (a.session["mode"], b.session["mode"]) == ("pro", "layman")
    assert a.client.get("/api/v1/soc/overview").status_code == 200
    assert b.client.get("/api/v1/soc/overview").status_code == 403
    b.choose("pro")
    a.choose("layman")
    assert (a.session["mode"], b.session["mode"]) == ("layman", "pro")


def test_a_new_token_keeps_the_mode(browsers):
    a, _ = browsers
    a.choose("pro")
    a.post("/api/v1/auth/refresh")
    assert a.session["mode"] == "pro"


def test_a_password_change_keeps_the_mode_and_ends_the_other_session(browsers):
    a, b = browsers
    a.choose("pro")
    assert a.post("/api/v1/auth/change-password",
                  {"current": PASSWORD, "new": "Another-Password-12345"}).status_code == 200
    assert a.session["mode"] == "pro"
    assert b.client.get("/api/v1/auth/session").status_code == 401


@pytest.mark.parametrize(("default", "expected"), [(None, "layman"), ("pro", "pro"), ("layman", "layman"), ("x", "layman")])
def test_a_new_session_starts_in_the_mode_of_the_setup(app, ctx, browsers, default, expected):
    ctx.consent.permits.write("monitoring", "g")
    ctx.settings_repo.set("onboarding", {"consent": True, "consent_version": CONSENT_VERSION, "consent_grant": "g", "default_mode": default})
    browsers[0].choose("pro")  # another session's choice is not taken over
    browsers[1].choose("layman")
    assert Browser(app).sign_in()["mode"] == expected


def test_signing_in_again_without_signing_out(ctx, browsers):
    """The browser goes on in its mode, and its earlier session is over."""
    a, b = browsers
    a.choose("pro")
    first = a.session["session_id"]
    ctx.db.execute("UPDATE sessions SET expires_ts = 1 WHERE session_id = ?", (first,))
    assert a.client.get("/api/v1/auth/session").status_code == 401
    assert a.sign_in()["mode"] == "pro"
    assert ctx.sessions.get(first)["revoked"]
    assert b.session["mode"] == "layman"


def test_after_signing_out_nothing_is_taken_over(browsers):
    a, _ = browsers
    a.choose("pro")
    a.post("/api/v1/auth/logout")
    assert a.sign_in()["mode"] == "layman"


@pytest.mark.parametrize("token", ["", "x", "a.b.c"])
def test_a_broken_cookie_neither_helps_nor_hinders_a_sign_in(app, ctx, browsers, token):
    c = Browser(app)
    c.client.set_cookie("sentrypi_session", token)
    assert c.sign_in()["mode"] == "layman"
    assert browsers[0].session["mode"] == "layman"


def test_a_forged_cookie_ends_no_session(app, browsers):
    import jwt

    victim = browsers[0].session["session_id"]
    c = Browser(app)
    c.client.set_cookie("sentrypi_session", jwt.encode({"sid": victim}, "x" * 32, algorithm="HS256"))
    c.sign_in()
    assert browsers[0].client.get("/api/v1/auth/session").status_code == 200


def test_a_refused_sign_in_ends_no_session(browsers):
    a, _ = browsers
    assert a.client.post("/api/v1/auth/login", json={"username": "admin", "password": "wrong"}).status_code == 401
    assert a.client.get("/api/v1/auth/session").status_code == 200


def test_a_session_from_before_the_change_keeps_what_it_showed(ctx, browsers):
    """No migration: such a session has no mode of its own, and the account's is still there."""
    a, b = browsers
    ctx.db.execute("DELETE FROM app_settings WHERE key LIKE 'session_mode:%'")
    ctx.settings_repo.set(f"mode:{a.session['user_id']}", "pro")
    assert (a.session["mode"], b.session["mode"]) == ("pro", "pro")
    b.choose("layman")
    assert (a.session["mode"], b.session["mode"]) == ("pro", "layman")
    assert ctx.settings_repo.get(f"mode:{a.session['user_id']}") == "pro", "an earlier version still finds it"


def test_modes_of_long_ended_sessions_are_dropped(app, ctx, browsers):
    a, b = browsers
    ctx.settings_repo.set("session_mode:s-gone", "pro")
    ctx.db.execute("UPDATE sessions SET expires_ts = expires_ts - 9*86400 WHERE session_id = ?", (a.session["session_id"],))
    Browser(app).sign_in()
    kept = [key for key in ctx.settings_repo.all() if key.startswith("session_mode:")]
    assert "session_mode:s-gone" not in kept
    assert len(kept) == 2
    assert b.session["mode"] == "layman"


@pytest.mark.parametrize("mode", ["", "admin", "PRO", None])
def test_only_the_two_modes_exist(browsers, mode):
    a, _ = browsers
    assert a.choose(mode).status_code == 400
    assert a.session["mode"] == "layman"


def test_professional_permits_nothing_that_home_does_not(ctx, browsers):
    """The same steps are asked for: consent, the confirmation of an action, the CSRF token."""
    a, _ = browsers
    answers = {}
    for mode in ("layman", "pro"):
        a.choose(mode)
        answers[mode] = [
            a.post("/api/v1/scan/run").status_code,
            a.post("/api/v1/remediation/confirm", {"token": "no-such"}).status_code,
            a.post("/api/v1/remediation/request", {"action": "block_ip", "target": "127.0.0.1"}).status_code,
            a.client.post("/api/v1/settings/mode", json={"mode": mode}).status_code,
        ]
    assert answers["pro"] == answers["layman"]
    assert all(status >= 400 for status in answers["pro"])


def test_every_stream_has_the_mode_of_its_own_session(browsers, ctx):
    import json

    a, b = browsers
    a.choose("pro")
    streams = {name: iter(x.client.get("/api/v1/events/stream", buffered=False).response)
               for name, x in (("a", a), ("b", b))}

    def read(name, wanted):
        for chunk in streams[name]:
            text = chunk.decode() if isinstance(chunk, bytes) else chunk
            if f"event: {wanted}\n" in text:
                return json.loads(text.split("data: ", 1)[1].split("\n")[0])
        raise AssertionError(wanted)

    assert read("a", "hello")["mode"] == "pro"
    assert read("b", "hello")["mode"] == "layman"
    alert = {"alert_id": "x", "title": "t", "rule_id": "SR-04", "mitre": ["T1571"], "severity": "high"}
    ctx.bus.publish("alert.new", alert)
    assert read("a", "alert.new")["rule_id"] == "SR-04"
    assert "rule_id" not in read("b", "alert.new")
    a.choose("layman")
    assert read("a", "session.mode") == {"mode": "layman"}
    ctx.bus.publish("alert.new", alert)
    assert "rule_id" not in read("a", "alert.new")


# ---------------------------------------------------------------------------
# what else belongs to a session or a stream (Stage 16D)
# ---------------------------------------------------------------------------
def test_the_stream_does_not_promise_to_keep_its_connection(browsers):
    """DEV-16D-01: the server closes it at the end. A browser that was told otherwise sent the
    next request over the dead connection, and waited up to 20 seconds."""
    a, _ = browsers
    stream = a.client.get("/api/v1/events/stream", buffered=False)
    assert "keep-alive" not in stream.headers.get("Connection", "").lower()
    assert stream.headers["Content-Type"].startswith("text/event-stream")
    stream.close()


def test_an_action_is_confirmed_in_the_session_that_asked(browsers, ctx):
    a, b = browsers
    asked = a.post("/api/v1/remediation/request",
                   {"action": "block_mac", "target": "84:0D:8E:AA:BB:CC"}).get_json()
    body = {key: asked[key] for key in ("action_id", "confirm_token")}
    refused = b.post("/api/v1/remediation/confirm", body)
    assert refused.status_code == 409 and "session" in refused.get_json()["error"]["message"]
    assert ctx.hal.bridge.blocked_macs == set()
    assert a.post("/api/v1/remediation/confirm", body).status_code == 200


def test_a_port_scan_is_confirmed_in_the_session_that_asked(browsers, ctx):
    a, b = browsers
    ctx.consent.permits.write("monitoring", "g")
    ctx.settings_repo.set("onboarding", {"consent": True, "consent_version": CONSENT_VERSION, "consent_grant": "g"})
    now = ctx.clock.now()
    ctx.devices.ensure("AA:00:00:00:00:09", ip="192.168.1.9", ts=now - 5 * 86400)
    device = ctx.devices.get_by_mac("AA:00:00:00:00:09")
    ctx.scan_permissions.give(device, actor="owner", now=now)
    asked = a.post(f"/api/v1/devices/{device.device_id}/portscan").get_json()
    path, body = f"/api/v1/portscans/{asked['scan_id']}/confirm", {"confirm_token": asked["confirm_token"]}
    refused = b.post(path, body)
    assert refused.status_code == 409 and "session" in refused.get_json()["error"]["message"]
    assert a.post(path, body).status_code == 202
    ctx.port_scans.join(5)


def test_no_block_is_accepted_where_it_would_do_nothing(browsers, ctx):
    a, _ = browsers
    ctx.bridge.simulated = False  # as on real hardware, whose bridge was never activated
    status = a.client.get("/api/v1/status").get_json()["bridge"]["enforcement"]
    assert status["state"] == "none" and "no effect" in status["reason"]
    answer = a.post("/api/v1/remediation/request", {"action": "block_mac", "target": "84:0D:8E:AA:BB:CC"})
    assert answer.status_code == 400 and "no effect" in answer.get_json()["error"]["message"]
    assert ctx.pending.list_pending() == [] and ctx.hal.bridge.blocked_macs == set()
