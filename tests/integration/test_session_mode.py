"""OBS-16C-02: the display mode belongs to an authenticated session, and permits nothing."""

from __future__ import annotations

import pytest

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
    ctx.settings_repo.set("onboarding", {"consent": True, "default_mode": default})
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
            a.post("/api/v1/remediation/request", {"action": "block_ip", "target": "192.168.1.1"}).status_code,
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
