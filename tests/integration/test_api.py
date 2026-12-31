"""End-to-end API tests (M12) — the contract the dashboard actually talks to.

These cover the requirement IDs that unit tests cannot reach because they only exist
at the HTTP boundary:

* T-AU-01 — an unchanged default password may touch exactly one endpoint
* T-AU-04 — the recovery key is single-use, bypasses MFA and forces a reset
* OQ-05   — the idle timeout ends a session regardless of the JWT's expiry
* FR-19   — login rate limit and a uniform failure message
* T-UI-02 — Layman mode strips technical identifiers from responses, not CSS
* T-OB-01 — monitoring cannot start without recorded ownership consent
* T-RM-*  — request → confirm → audit → rollback over HTTP
* SEC     — cross-origin mutations are refused

Every test drives a real Flask app built by ``create_app`` against a fresh mock
appliance; no route is stubbed.
"""

from __future__ import annotations

import time
from urllib.parse import parse_qs, urlparse

import pytest

from sentrypi.core.models import Alert, Severity
from sentrypi.services.onboarding.consent import CONSENT_VERSION

PASSWORD = "Seed-Password-12345"
NEW_PASSWORD = "Rotated-Password-67890"


@pytest.fixture
def api(settings):
    from sentrypi.app import create_app

    app = create_app(
        settings, simulate=True, scenario=None, notify=False, initial_password=PASSWORD
    )
    ctx = app.extensions["sentrypi"]
    runner = getattr(ctx, "runner", None)
    if runner is not None:
        runner.stop()
        runner.join(timeout=5)
    try:
        yield app.test_client(), ctx
    finally:
        ctx.stop()


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _session_cookie_from_response(resp) -> str | None:
    """Extract the sentrypi_session cookie value from a response's Set-Cookie header."""
    set_cookie = resp.headers.get("Set-Cookie", "")
    for part in set_cookie.split(";"):
        part = part.strip()
        if part.startswith("sentrypi_session="):
            return part.split("=", 1)[1]
    return None


def login(client, password: str = PASSWORD):
    return client.post(
        "/api/v1/auth/login", json={"username": "admin", "password": password}
    )


def _alert_payload(events: list[dict]) -> dict:
    """Pick the alert out of the feed by name, never by position.

    A running appliance publishes ``metrics.tick`` and ``system.status`` around the
    same time, so ``events[0]`` is not necessarily the alert.
    """
    for item in events:
        if item["event"] == "alert.new":
            return item["payload"]
    raise AssertionError(f"no alert.new event in the feed: {[e['event'] for e in events]}")


def full_access(client) -> dict[str, str]:
    """Log in with the seeded password, rotate it, return headers with a fresh token.

    The session token is carried in an HttpOnly cookie; the test client sends it
    automatically on subsequent requests. We also pass it explicitly in the
    Authorization header for clarity.
    """
    resp = login(client)
    assert resp.status_code == 200, resp.get_json()
    token = _session_cookie_from_response(resp)
    assert token, "session cookie not set by login"
    changed = client.post(
        "/api/v1/auth/change-password",
        json={"current": PASSWORD, "new": NEW_PASSWORD},
        headers=_bearer(token),
    )
    assert changed.status_code == 200, changed.get_json()
    new_token = _session_cookie_from_response(changed) or changed.get_json().get("token")
    assert new_token, "no session token after password change"
    return _bearer(new_token)


# ---------------------------------------------------------------------------
# health, session guard
# ---------------------------------------------------------------------------
class TestSessionGuard:
    def test_health_is_public_and_honest(self, api):
        client, _ctx = api
        resp = client.get("/api/v1/health")
        assert resp.status_code == 200
        body = resp.get_json()
        assert body["status"] == "ok"
        assert body["single_user"] is True
        assert body["offline_capable"] is True

    def test_private_endpoints_reject_a_missing_token(self, api):
        client, _ctx = api
        resp = client.get("/api/v1/status")
        assert resp.status_code == 401
        assert resp.get_json()["error"]["code"] == "unauthorized"

    def test_a_forged_token_is_rejected(self, api):
        client, _ctx = api
        resp = client.get("/api/v1/status", headers=_bearer("not.a.jwt"))
        assert resp.status_code == 401
        assert resp.get_json()["error"]["code"] in {"token_invalid", "unauthorized"}

    def test_cross_origin_mutations_are_refused(self, api):
        client, _ctx = api
        headers = full_access(client)
        resp = client.post(
            "/api/v1/settings/mode",
            json={"mode": "pro"},
            headers={**headers, "Origin": "http://evil.example"},
        )
        assert resp.status_code == 403
        assert resp.get_json()["error"]["code"] == "bad_origin"


# ---------------------------------------------------------------------------
# T-AU-01 / T-AU-04
# ---------------------------------------------------------------------------
class TestAccountLifecycle:
    def test_t_au_01_default_password_reaches_only_the_change_flow(self, api):
        client, _ctx = api
        resp = login(client)
        assert resp.status_code == 200
        token = _session_cookie_from_response(resp)
        assert token, "session cookie not set"
        assert resp.get_json()["session"]["must_change"] is True

        # The one endpoint the seeded account is allowed to use works...
        session = client.get("/api/v1/auth/session", headers=_bearer(token))
        assert session.status_code == 200
        assert session.get_json()["must_change"] is True

        # ...everything else is refused until the password is rotated.
        blocked = client.get("/api/v1/status", headers=_bearer(token))
        assert blocked.status_code == 403
        assert blocked.get_json()["error"]["code"] == "password_change_required"

        changed = client.post(
            "/api/v1/auth/change-password",
            json={"current": PASSWORD, "new": NEW_PASSWORD},
            headers=_bearer(token),
        )
        assert changed.status_code == 200

        # The response must carry the rotated session — otherwise the browser keeps
        # its stale must_change=true and stays stuck on the password screen.
        assert changed.get_json()["session"]["must_change"] is False

        fresh_token = _session_cookie_from_response(changed)
        assert fresh_token, "session cookie not set by change-password"
        fresh = client.get("/api/v1/status", headers=_bearer(fresh_token))
        assert fresh.status_code == 200

    def test_a_wrong_password_and_an_unknown_user_share_one_message(self, api):
        client, _ctx = api
        wrong = login(client, "definitely-not-the-password")
        unknown = client.post(
            "/api/v1/auth/login",
            json={"username": "nobody", "password": "definitely-not-the-password"},
        )
        assert wrong.status_code == unknown.status_code == 401
        assert wrong.get_json()["error"]["message"] == unknown.get_json()["error"]["message"]

    def test_login_is_rate_limited(self, api):
        pytest.importorskip("flask_limiter")
        client, _ctx = api
        for _ in range(5):
            assert login(client, "wrong-password").status_code == 401
        resp = login(client, "wrong-password")
        assert resp.status_code == 429
        assert resp.get_json()["error"]["code"] == "rate_limited"

    def test_t_au_04_the_recovery_key_is_single_use(self, api):
        client, _ctx = api
        headers = full_access(client)

        regen = client.post(
            "/api/v1/auth/regenerate-recovery-key",
            json={"password": NEW_PASSWORD},
            headers=headers,
        )
        assert regen.status_code == 200
        key = regen.get_json()["recovery_key"]
        assert regen.get_json()["shown_once"] is True

        client.post("/api/v1/auth/logout", headers=headers)
        used = client.post("/api/v1/auth/recovery", json={"key": key})
        assert used.status_code == 200
        temporary = used.get_json()["temporary_password"]
        assert used.get_json()["must_change"] is True

        # The temporary password works, but only for the change flow.
        temp_login = login(client, temporary)
        assert temp_login.status_code == 200
        temp_token = _session_cookie_from_response(temp_login)
        assert temp_token, "session cookie not set by temp login"
        blocked = client.get("/api/v1/status", headers=_bearer(temp_token))
        assert blocked.status_code == 403

        # Spent keys are dead, whatever password they once produced.
        again = client.post("/api/v1/auth/recovery", json={"key": key})
        assert again.status_code == 400
        assert again.get_json()["error"]["code"] == "recovery_used"

    def test_enabling_totp_makes_the_password_alone_not_enough(self, api):
        client, _ctx = api
        pyotp = pytest.importorskip("pyotp")
        headers = full_access(client)

        begin = client.post("/api/v1/auth/totp/begin", headers=headers)
        assert begin.status_code == 200
        body = begin.get_json()
        # D-11: the response carries only the provisioning URI (rendered as a QR code
        # by an authenticator app); the bare secret is no longer a separate field.
        assert "secret" not in body
        query = parse_qs(urlparse(body["uri"]).query)
        secret = query["secret"][0]

        confirm = client.post(
            "/api/v1/auth/totp/confirm", json={"code": pyotp.TOTP(secret).now()},
            headers=headers,
        )
        assert confirm.status_code == 200

        without_code = login(client, NEW_PASSWORD)
        assert without_code.status_code == 401
        assert without_code.get_json()["error"]["code"] == "totp_required"

        with_code = client.post(
            "/api/v1/auth/login",
            json={"username": "admin", "password": NEW_PASSWORD,
                  "totp": pyotp.TOTP(secret).now()},
        )
        assert with_code.status_code == 200

    def test_oq_05_idle_timeout_ends_the_session(self, api):
        client, ctx = api
        headers = full_access(client)

        session = client.get("/api/v1/auth/session", headers=headers)
        assert session.status_code == 200
        session_id = session.get_json()["session_id"]

        # The JWT is still young; the session has not been touched for an hour.
        ctx.sessions.db.execute(
            "UPDATE sessions SET last_seen_ts=? WHERE session_id=?",
            (time.time() - 3600, session_id),
        )
        resp = client.get("/api/v1/status", headers=headers)
        assert resp.status_code == 401
        assert resp.get_json()["error"]["code"] == "session_idle_timeout"

        # The timeout revokes the session, so it cannot be resumed afterwards either.
        again = client.get("/api/v1/status", headers=headers)
        assert again.status_code == 401


# ---------------------------------------------------------------------------
# T-UI-02 / T-OB-01
# ---------------------------------------------------------------------------
class TestDashboardContract:
    def test_t_ui_02_layman_responses_carry_no_technical_identifiers(self, api):
        client, ctx = api
        headers = full_access(client)
        ctx.alerts.insert(
            Alert(
                alert_id="al-ui02", ts=ctx.clock.now(), severity=Severity.HIGH,
                title="Unusual upload from the camera", source="rules",
                device_id="dev-demo", device_name="front-door-camera",
                description="The camera sent far more data than usual.",
                rule_id="SR-01", mitre=["T0814"],
                evidence={"observed": 943_718_400, "threshold": 524_288_000},
            ),
            cooldown_s=0,
        )

        layman = client.get("/api/v1/alerts", headers=headers)
        assert layman.status_code == 200
        items = layman.get_json()
        assert items, "the seeded alert must be visible"
        for item in items:
            for key in ("rule_id", "mitre", "evidence", "device_id", "threshold", "observed"):
                assert key not in item, f"{key} leaked into the Layman view"
        assert items[0]["alert_id"] == "al-ui02", "stripping must not drop the alert"

        toggled = client.post("/api/v1/settings/mode", json={"mode": "pro"}, headers=headers)
        assert toggled.status_code == 200

        pro = client.get("/api/v1/alerts", headers=headers).get_json()
        mine = next(a for a in pro if a["alert_id"] == "al-ui02")
        assert mine["rule_id"] == "SR-01"
        assert mine["mitre"] == ["T0814"]
        assert mine["device_id"] == "dev-demo"

    def test_layman_devices_keep_their_routing_handle(self, api):
        """Home mode must still be able to open the drawer and verify devices.

        ``device_id`` is stripped from *alerts* (above) but kept on device
        payloads: without it the browser requests /api/v1/devices/undefined.
        """
        client, ctx = api
        headers = full_access(client)

        from sentrypi.core.models import Device, DeviceClass

        ctx.devices.upsert(
            Device(
                device_id="dev-drawer", mac="B8:27:EB:44:55:66", ip="192.168.50.20",
                hostname="hallway-bulb", vendor="Philips", device_class=DeviceClass.IOT,
                first_seen=ctx.clock.now() - 3600, last_seen=ctx.clock.now(),
            )
        )

        items = client.get("/api/v1/devices", headers=headers).get_json()
        assert items, "the mock appliance must announce devices"
        handle = items[0]["device_id"]
        assert handle, "Layman device payloads keep their routing handle"
        # Device-identifying metadata must not leak into the Layman view.
        for key in ("mac", "ip", "hostname", "vendor", "model", "services"):
            assert key not in items[0], f"Layman device payload leaked {key!r}"

        detail = client.get(f"/api/v1/devices/{handle}", headers=headers)
        assert detail.status_code == 200
        assert detail.get_json()["device_id"] == handle

        queue = client.get("/api/v1/devices/queue", headers=headers)
        assert queue.status_code == 200
        for pending in queue.get_json():
            assert pending.get("device_id"), "the queue's buttons need the handle"

    def test_t_ob_01_monitoring_requires_recorded_consent(self, api):
        client, _ctx = api

        pre_login = client.get("/api/v1/onboarding/state")
        assert pre_login.status_code == 200
        body = pre_login.get_json()
        assert body["consent"] is False and body["requires_consent"] is True
        assert "steps" not in body, "pre-login callers get only what the wizard needs"

        headers = full_access(client)
        refused = client.post(
            "/api/v1/onboarding/consent", json={"accepted": False}, headers=headers
        )
        assert refused.status_code == 403
        assert refused.get_json()["error"]["code"] == "consent_required"

        accepted = client.post(
            "/api/v1/onboarding/consent", json={"accepted": True}, headers=headers
        )
        assert accepted.status_code == 200

        # Completing without consent is impossible...
        done = client.post(
            "/api/v1/onboarding/complete", json={"mode": "pro"}, headers=headers
        )
        assert done.status_code == 200 and done.get_json()["mode"] == "pro"

        state = client.get("/api/v1/onboarding/state", headers=headers).get_json()
        assert state["consent"] is True and state["completed"] is True
        assert "steps" in state and "consent_text" in state

    def test_mitre_coverage_is_served_in_pro_mode(self, api):
        import json as _json
        import re

        client, _ctx = api
        headers = full_access(client)
        client.post("/api/v1/settings/mode", json={"mode": "pro"}, headers=headers)
        resp = client.get("/api/v1/mitre", headers=headers)
        assert resp.status_code == 200
        assert re.search(r"T0\d{3}", _json.dumps(resp.get_json())), "no technique ids served"

    def test_events_feed_requires_auth_and_honours_layman_mode(self, api):
        """The live feed is not a public back door into the technical detail.

        Regression: both /events/recent and /events/stream were unauthenticated and
        broadcast unfiltered alert payloads (rule id, MITRE, addresses), bypassing
        the T-UI-02 stripping that the REST layer performs.
        """
        client, ctx = api

        assert client.get("/api/v1/events/recent").status_code == 401
        assert client.get("/api/v1/events/stream").status_code == 401

        ctx.bus.publish("alert.new", Alert(
            alert_id="al-feed", ts=ctx.clock.now(), severity=Severity.HIGH,
            title="Unusual upload", source="rules", device_id="dev-feed",
            device_name="front-door-camera", rule_id="SR-01", mitre=["T1041"],
            evidence={"src_ip": "192.168.1.9", "observed": 1_000_000},
        ).to_dict())

        headers = full_access(client)
        layman = client.get("/api/v1/events/recent", headers=headers)
        assert layman.status_code == 200
        payload = _alert_payload(layman.get_json()["events"])
        for key in ("rule_id", "mitre", "evidence", "device_id", "src_ip", "dedup_key"):
            assert key not in payload, f"{key} leaked through the live feed"
        assert payload["alert_id"] == "al-feed"

        client.post("/api/v1/settings/mode", json={"mode": "pro"}, headers=headers)
        pro = client.get("/api/v1/events/recent", headers=headers).get_json()
        assert _alert_payload(pro["events"])["rule_id"] == "SR-01"

    def test_query_parameters_are_validated_not_trusted(self, api):
        """``?limit=abc`` used to be a 500; it is a client error."""
        client, _ctx = api
        headers = full_access(client)
        for path in ("/api/v1/alerts?limit=abc", "/api/v1/remediation/history?limit=abc",
                     "/api/v1/alerts?limit=0"):
            resp = client.get(path, headers=headers)
            assert resp.status_code == 400, f"{path} -> {resp.status_code}"
            assert resp.get_json()["error"]["code"] == "bad_request"

    def test_socketio_requires_auth_and_filters_like_sse(self, api):
        """Regression: the Socket.IO transport was an anonymous, unfiltered feed.

        It used to subscribe globally and broadcast every payload, so any client on
        the LAN could connect without a token and read rule ids, MITRE techniques and
        addresses that T-UI-02 strips from the REST and SSE views.
        """
        client, ctx = api
        socketio = client.application.extensions["socketio"]
        assert socketio is not None, "the documented Socket.IO contract must stay wired"

        assert not socketio.test_client(client.application).is_connected()
        assert not socketio.test_client(
            client.application, auth={"token": "not.a.jwt"}
        ).is_connected()

        headers = full_access(client)
        token = headers["Authorization"].split()[1]
        listener = socketio.test_client(client.application, auth={"token": token})
        assert listener.is_connected()

        def publish(alert_id: str) -> None:
            ctx.bus.publish(
                "alert.new",
                Alert(
                    alert_id=alert_id, ts=ctx.clock.now(), severity=Severity.HIGH,
                    title="Unusual upload", source="rules", device_id="dev-socket",
                    device_name="front-door-camera", rule_id="SR-01", mitre=["T1041"],
                    dedup_key="SR-01|dev-socket",
                    evidence={"src_ip": "192.168.1.9", "observed": 1_000_000},
                ).to_dict(),
            )

        def received() -> dict:
            events = [
                {"event": item["name"], "payload": item["args"][0]}
                for item in listener.get_received()
            ]
            return _alert_payload(events)

        publish("al-socket-layman")
        layman = received()
        assert layman["alert_id"] == "al-socket-layman"
        for key in ("rule_id", "mitre", "evidence", "dedup_key", "device_id", "src_ip"):
            assert key not in layman, f"{key} leaked through the socket feed"

        assert client.post(
            "/api/v1/settings/mode", json={"mode": "pro"}, headers=headers
        ).status_code == 200
        listener.get_received()
        publish("al-socket-pro")
        pro = received()
        assert pro["alert_id"] == "al-socket-pro"
        assert pro["rule_id"] == "SR-01" and pro["mitre"] == ["T1041"]

        # A revoked session stops receiving: the listener re-authenticates per event
        # instead of trusting the mode it had at handshake time.
        assert client.post("/api/v1/auth/logout", json={}, headers=headers).status_code == 200
        publish("al-socket-revoked")
        assert listener.get_received() == []

    def test_event_stream_accepts_a_query_token_for_event_source(self, api):
        """EventSource cannot set headers, so ?token= is the supported transport."""
        client, _ctx = api
        headers = full_access(client)
        token = headers["Authorization"].split()[1]
        resp = client.get(f"/api/v1/events/stream?token={token}", buffered=False)
        assert resp.status_code == 200
        assert resp.headers["Content-Type"].startswith("text/event-stream")
        resp.close()


# ---------------------------------------------------------------------------
# T-RM-* over HTTP
# ---------------------------------------------------------------------------
class TestRemediationFlow:
    def test_remediation_is_two_phase_and_fully_audited(self, api):
        client, ctx = api
        headers = full_access(client)

        requested = client.post(
            "/api/v1/remediation/request",
            json={"action": "block_mac", "target": "84:0D:8E:AA:BB:CC"},
            headers=headers,
        )
        assert requested.status_code == 201
        body = requested.get_json()
        assert "not applied until it is confirmed" in body["warning"]
        assert ctx.hal.bridge.blocked_macs == set(), "requesting must not touch the kernel"

        wrong = client.post(
            "/api/v1/remediation/confirm",
            json={"action_id": body["action_id"], "confirm_token": "guessing"},
            headers=headers,
        )
        assert wrong.status_code == 409
        assert ctx.hal.bridge.blocked_macs == set()

        confirmed = client.post(
            "/api/v1/remediation/confirm",
            json={"action_id": body["action_id"], "confirm_token": body["confirm_token"]},
            headers=headers,
        )
        assert confirmed.status_code == 200 and confirmed.get_json()["ok"] is True
        assert "84:0D:8E:AA:BB:CC" in ctx.hal.bridge.blocked_macs

        audit = client.get("/api/v1/remediation/audit-verify", headers=headers).get_json()
        assert audit["ok"] is True and audit["entries"] >= 2

        rolled = client.post(
            "/api/v1/remediation/rollback",
            json={"action_id": body["action_id"]},
            headers=headers,
        )
        assert rolled.status_code == 200
        assert "84:0D:8E:AA:BB:CC" not in ctx.hal.bridge.blocked_macs

        history = client.get("/api/v1/remediation/history", headers=headers).get_json()
        statuses = {entry["status"] for entry in history}
        assert {"requested", "executed", "rolled_back"} <= statuses
        assert client.get(
            "/api/v1/remediation/audit-verify", headers=headers
        ).get_json()["ok"] is True, "the chain must survive a rollback"

    def test_a_malformed_target_is_rejected_by_the_api(self, api):
        client, _ctx = api
        headers = full_access(client)
        resp = client.post(
            "/api/v1/remediation/request",
            json={"action": "block_mac", "target": "AA:BB:CC:DD:EE:FF; rm -rf /"},
            headers=headers,
        )
        assert resp.status_code == 400
        assert resp.get_json()["error"]["code"] == "invalid_target"


# ---------------------------------------------------------------------------
# session lifetime, and the boolean fields that are easy to get backwards
# ---------------------------------------------------------------------------
class TestSessionLifetime:
    def test_the_jwt_can_be_rotated_while_the_session_is_alive(self, api):
        """OQ-05: a 15-minute JWT must not sign an active operator out."""
        client, _ctx = api
        headers = full_access(client)

        refreshed = client.post("/api/v1/auth/refresh", json={}, headers=headers)
        assert refreshed.status_code == 200, refreshed.get_json()
        token = _session_cookie_from_response(refreshed)
        assert token, "session cookie not set by refresh"
        assert token != headers["Authorization"].split()[1]
        assert client.get("/api/v1/auth/session", headers=_bearer(token)).status_code == 200
        assert client.get("/api/v1/alerts", headers=_bearer(token)).status_code == 200

    def test_a_signed_out_session_cannot_rotate_its_token(self, api):
        client, _ctx = api
        headers = full_access(client)
        assert client.post("/api/v1/auth/logout", json={}, headers=headers).status_code == 200
        assert client.post("/api/v1/auth/refresh", json={}, headers=headers).status_code == 401


class TestBooleanFields:
    def test_a_json_false_un_verifies_a_device(self, api):
        """``bool("false")`` is True: the API must not read "false" as trusted."""
        from sentrypi.core.models import TrustState

        client, ctx = api
        headers = full_access(client)
        device = ctx.devices.ensure("AA:BB:CC:DD:EE:01")

        resp = client.post(
            f"/api/v1/devices/{device.device_id}/verify",
            json={"trusted": False},
            headers=headers,
        )
        assert resp.status_code == 200, resp.get_json()
        assert ctx.devices.get(device.device_id).trust is TrustState.IGNORED


class TestDeviceEdit:
    """PATCH /api/v1/devices/<id>: FR-04 owner name, labels and fragile flag."""

    def test_the_owner_can_name_label_and_mark_a_device_fragile(self, api):
        client, ctx = api
        headers = full_access(client)
        device = ctx.devices.ensure("AA:BB:CC:DD:EE:10", ip="192.168.1.30", hostname="esp-1")
        resp = client.patch(
            f"/api/v1/devices/{device.device_id}",
            json={"name": "  Garage   door ", "labels": ["outside", "outside", "garage"], "fragile": True},
            headers=headers,
        )
        assert resp.status_code == 200, resp.get_json()
        body = resp.get_json()["device"]
        assert body["display_name"] == "Garage door"
        stored = ctx.devices.get(device.device_id)
        assert stored.name == "Garage door"
        assert stored.labels == ["outside", "garage"]
        assert stored.fragile is True

    def test_null_name_clears_it(self, api):
        client, ctx = api
        headers = full_access(client)
        device = ctx.devices.ensure("AA:BB:CC:DD:EE:11", hostname="esp-2")
        client.patch(f"/api/v1/devices/{device.device_id}", json={"name": "X"}, headers=headers)
        resp = client.patch(f"/api/v1/devices/{device.device_id}", json={"name": None}, headers=headers)
        assert resp.status_code == 200
        assert ctx.devices.get(device.device_id).display_name == "esp-2"

    @pytest.mark.parametrize(
        "body",
        [
            {},
            {"colour": "red"},
            {"name": 5},
            {"name": "x" * 65},
            {"name": "bad\u0000name"},
            {"labels": "kitchen"},
            {"labels": [1]},
            {"labels": [f"l{i}" for i in range(11)]},
            {"fragile": "false"},
        ],
    )
    def test_bad_input_is_refused(self, api, body):
        client, ctx = api
        headers = full_access(client)
        device = ctx.devices.ensure("AA:BB:CC:DD:EE:12")
        resp = client.patch(f"/api/v1/devices/{device.device_id}", json=body, headers=headers)
        assert resp.status_code == 400, resp.get_json()
        assert ctx.devices.get(device.device_id).fragile is False

    def test_a_non_object_body_is_refused(self, api):
        client, ctx = api
        headers = full_access(client)
        device = ctx.devices.ensure("AA:BB:CC:DD:EE:13")
        resp = client.patch(f"/api/v1/devices/{device.device_id}", json=["x"], headers=headers)
        assert resp.status_code == 400

    def test_an_unknown_device_is_404(self, api):
        client, _ctx = api
        headers = full_access(client)
        resp = client.patch("/api/v1/devices/nope", json={"name": "x"}, headers=headers)
        assert resp.status_code == 404

    def test_editing_needs_a_session(self, api):
        client, ctx = api
        device = ctx.devices.ensure("AA:BB:CC:DD:EE:14")
        resp = client.patch(f"/api/v1/devices/{device.device_id}", json={"name": "x"})
        assert resp.status_code in {401, 403}  # CSRF or missing session, never applied
        assert ctx.devices.get(device.device_id).name is None

    def test_a_cross_origin_edit_is_refused(self, api):
        client, ctx = api
        headers = full_access(client)
        device = ctx.devices.ensure("AA:BB:CC:DD:EE:15")
        resp = client.patch(
            f"/api/v1/devices/{device.device_id}",
            json={"fragile": False},
            headers={**headers, "Origin": "https://evil.example"},
        )
        assert resp.status_code == 403


def _store_alert(ctx, alert_id: str = "al-x", **kwargs) -> Alert:
    base = dict(alert_id=alert_id, ts=ctx.clock.now(), severity=Severity.HIGH,
                title="Outbound volume high", source="rules", device_id="dev-1",
                device_name="hallway-bulb", rule_id="SR-01", dedup_key=f"k-{alert_id}")
    base.update(kwargs)
    item = Alert(**base)
    ctx.alerts.insert(item)
    return item


class TestAlertLifecycle:
    """POST /alerts/<id>/status, mutes, and the status filter (blueprint 8.3)."""

    def test_resolve_closes_it_and_records_the_owner(self, api):
        client, ctx = api
        headers = full_access(client)
        _store_alert(ctx)
        resp = client.post("/api/v1/alerts/al-x/status",
                           json={"status": "resolved", "note": "patched it"}, headers=headers)
        assert resp.status_code == 200, resp.get_json()
        stored = ctx.alerts.get("al-x")
        assert (stored.status, stored.status_by, stored.status_note) == ("resolved", "admin", "patched it")
        open_ids = [a["alert_id"] for a in
                    client.get("/api/v1/alerts?status=open", headers=headers).get_json()]
        assert "al-x" not in open_ids
        history = client.get("/api/v1/alerts/al-x/history", headers=headers).get_json()
        assert history[0]["action"] == "resolved"

    def test_dismiss_with_a_mute_suppresses_the_next_one(self, api):
        client, ctx = api
        headers = full_access(client)
        _store_alert(ctx)
        resp = client.post("/api/v1/alerts/al-x/status",
                           json={"status": "dismissed", "mute_hours": 24}, headers=headers)
        assert resp.status_code == 200, resp.get_json()
        mute = resp.get_json()["mute"]
        assert mute["expires_ts"] == pytest.approx(ctx.clock.now() + 24 * 3600)

        from sentrypi.core.models import Detection

        # The next alert of the same kind on the same device arrives already closed.
        repeat = Alert(alert_id="al-z", ts=ctx.clock.now(), severity=Severity.HIGH,
                       title="Outbound volume high", source="rules", device_id="dev-1",
                       rule_id="SR-01", dedup_key="k-z")
        ctx.pipeline.submit(Detection(alert=repeat, dedup_key="k-z"), now=ctx.clock.now())
        assert ctx.alerts.get("al-z").status == "suppressed"

        mutes = client.get("/api/v1/alerts/mutes", headers=headers).get_json()
        assert [m["mute_id"] for m in mutes] == [mute["mute_id"]]
        lifted = client.delete(f"/api/v1/alerts/mutes/{mute['mute_id']}", headers=headers)
        assert lifted.status_code == 200
        assert client.get("/api/v1/alerts/mutes", headers=headers).get_json() == []
        assert client.delete(f"/api/v1/alerts/mutes/{mute['mute_id']}", headers=headers).status_code == 404

    def test_reopen(self, api):
        client, ctx = api
        headers = full_access(client)
        _store_alert(ctx)
        client.post("/api/v1/alerts/al-x/status", json={"status": "dismissed"}, headers=headers)
        resp = client.post("/api/v1/alerts/al-x/status", json={"status": "new"}, headers=headers)
        assert resp.status_code == 200
        assert ctx.alerts.get("al-x").status == "new"

    @pytest.mark.parametrize(
        "body",
        [
            {},
            {"status": "suppressed"},
            {"status": "deleted"},
            {"status": "resolved", "mute_hours": 5},
            {"status": "dismissed", "mute_hours": -1},
            {"status": "dismissed", "mute_hours": 721},
            {"status": "dismissed", "mute_hours": "24"},
            {"status": "dismissed", "mute_hours": True},
            {"status": "resolved", "note": "x" * 201},
            {"status": "resolved", "extra": 1},
        ],
    )
    def test_bad_input_is_refused(self, api, body):
        client, ctx = api
        headers = full_access(client)
        _store_alert(ctx)
        resp = client.post("/api/v1/alerts/al-x/status", json=body, headers=headers)
        assert resp.status_code == 400, resp.get_json()
        assert ctx.alerts.get("al-x").status == "new"
        assert ctx.alert_mutes.active(ctx.clock.now()) == []

    def test_an_alert_without_a_rule_cannot_be_muted(self, api):
        client, ctx = api
        headers = full_access(client)
        _store_alert(ctx, rule_id=None)
        resp = client.post("/api/v1/alerts/al-x/status",
                           json={"status": "dismissed", "mute_hours": 1}, headers=headers)
        assert resp.status_code == 400

    def test_unknown_alert_is_404(self, api):
        client, _ctx = api
        headers = full_access(client)
        resp = client.post("/api/v1/alerts/nope/status", json={"status": "resolved"}, headers=headers)
        assert resp.status_code == 404

    def test_a_bad_status_filter_is_refused(self, api):
        client, _ctx = api
        headers = full_access(client)
        assert client.get("/api/v1/alerts?status=bogus", headers=headers).status_code == 400

    def test_home_mode_still_knows_whether_it_can_mute(self, api):
        client, ctx = api
        headers = full_access(client)
        _store_alert(ctx)
        item = next(a for a in client.get("/api/v1/alerts", headers=headers).get_json()
                    if a["alert_id"] == "al-x")
        assert "rule_id" not in item and item["can_mute"] is True


class TestNetworkMap:
    def test_the_map_groups_simulated_destinations_by_country(self, api):
        from sentrypi.hal.interfaces import PacketMeta
        from sentrypi.services.capture.destinations import DestinationTracker

        client, ctx = api
        headers = full_access(client)
        # The simulation may tick before the fixture stops it (seen on slow Windows
        # runners), so start from an empty table to count only this frame.
        ctx.destinations = DestinationTracker()
        ctx.destinations.observe(
            PacketMeta(ts=ctx.clock.now(), src_mac="aa", dst_mac="bb", src_ip="192.168.1.2",
                       dst_ip="8.8.8.8", length=500, is_outbound=True),
            None,
        )
        data = client.get("/api/v1/map", headers=headers).get_json()
        assert data["source"] == "simulated"
        assert data["total_bytes"] == 500
        assert len(data["countries"]) == 1 and data["countries"][0]["bytes"] == 500
        assert "top_destinations" not in data  # Home mode: no addresses

        client.post("/api/v1/settings/mode", json={"mode": "pro"}, headers=headers)
        pro = client.get("/api/v1/map", headers=headers).get_json()
        assert pro["top_destinations"][0]["ip"] == "8.8.8.8"


# ---------------------------------------------------------------------------
# port scans, backups, threat intel (wiring of M06, backup and M15)
# ---------------------------------------------------------------------------
def _scan_target(ctx):
    from sentrypi.core.models import Device, DeviceClass, TrustState

    device = Device(device_id="dev-nas", mac="aa:bb:cc:00:00:99", ip="192.168.1.99", hostname="study-nas",
                    vendor="Synology", device_class=DeviceClass.NAS, trust=TrustState.VERIFIED,
                    first_seen=ctx.clock.now(), last_seen=ctx.clock.now())
    ctx.devices.upsert(device)
    return device


class TestPortScanApi:
    def test_refused_until_ownership_is_confirmed(self, api):
        client, ctx = api
        headers = full_access(client)
        _scan_target(ctx)
        resp = client.post("/api/v1/devices/dev-nas/portscan", json={}, headers=headers)
        assert resp.status_code == 409 and "own this network" in resp.get_json()["error"]["message"]

    def test_request_confirm_and_read_the_result(self, api):
        client, ctx = api
        headers = full_access(client)
        _scan_target(ctx)
        ctx.consent.permits.write("monitoring", "g")
        ctx.settings_repo.set("onboarding", {"consent": True, "consent_version": CONSENT_VERSION, "consent_grant": "g"})
        ctx.scan_permissions.give(ctx.devices.get("dev-nas"), actor="owner", now=ctx.clock.now())

        requested = client.post("/api/v1/devices/dev-nas/portscan", json={"ports": [80, 443, 23]}, headers=headers)
        assert requested.status_code == 201, requested.get_json()
        body = requested.get_json()
        assert "ip" not in body and body["confirm_token"]  # Home mode: no address

        confirmed = client.post(f"/api/v1/portscans/{body['scan_id']}/confirm",
                                json={"confirm_token": body["confirm_token"]}, headers=headers)
        assert confirmed.status_code == 202, confirmed.get_json()
        ctx.port_scans.join(timeout=5)

        client.post("/api/v1/settings/mode", json={"mode": "pro"}, headers=headers)
        result = client.get(f"/api/v1/portscans/{body['scan_id']}", headers=headers).get_json()
        assert result["status"] == "done", result
        assert sorted(p["port"] for p in result["open_ports"]) == [23, 80, 443]
        assert any(r["action"] == "port_scan" for r in ctx.audit.list())
        assert any(a.source == "scan" and a.device_id == "dev-nas" for a in ctx.alerts.list())
        assert client.get("/api/v1/portscans", headers=headers).get_json()[0]["scan_id"] == body["scan_id"]

    def test_bad_ports_and_unknown_devices(self, api):
        client, ctx = api
        headers = full_access(client)
        _scan_target(ctx)
        assert client.post("/api/v1/devices/dev-nas/portscan", json={"ports": [0]}, headers=headers).status_code == 400
        assert client.post("/api/v1/devices/dev-nas/portscan", json={"ports": "80"}, headers=headers).status_code == 400
        assert client.post("/api/v1/devices/nope/portscan", json={}, headers=headers).status_code == 404
        assert client.get("/api/v1/portscans/ps-nope", headers=headers).status_code == 404


class TestBackupApi:
    def test_create_list_verify(self, api):
        client, _ctx = api
        headers = full_access(client)
        created = client.post("/api/v1/backups", json={"notes": "before the update"}, headers=headers)
        assert created.status_code == 201, created.get_json()
        backup = created.get_json()
        assert backup["notes"].startswith("before the update") and "archive_path" not in backup
        assert backup["encrypted"] is False  # no SENTRYPI_BACKUP_KEY in tests

        listing = client.get("/api/v1/backups", headers=headers).get_json()
        assert listing["available"] and listing["backups"][0]["backup_id"] == backup["backup_id"]
        assert listing["schedule"]["enabled"] is False  # dev default

        verified = client.post(f"/api/v1/backups/{backup['backup_id']}/verify", headers=headers).get_json()
        assert verified["ok"] is True, verified

    def test_restore_needs_confirmation_and_the_password(self, api):
        client, ctx = api
        headers = full_access(client)
        backup = client.post("/api/v1/backups", json={}, headers=headers).get_json()
        _store_alert(ctx, alert_id="al-after-backup")
        url = f"/api/v1/backups/{backup['backup_id']}/restore"

        preview = client.post(url, json={}, headers=headers).get_json()
        assert preview["pending_confirmation"] is True
        assert ctx.alerts.get("al-after-backup") is not None  # a preview changes nothing

        wrong = client.post(url, json={"confirm": True, "password": "nope"}, headers=headers)
        assert wrong.status_code == 403
        assert ctx.alerts.get("al-after-backup") is not None

        done = client.post(url, json={"confirm": True, "password": NEW_PASSWORD}, headers=headers)
        assert done.status_code == 200, done.get_json()
        assert done.get_json()["safety_backup"]["backup_id"] != backup["backup_id"]
        assert ctx.alerts.get("al-after-backup") is None  # the database is the backup's
        assert any(r["action"] == "restore_backup" for r in ctx.audit.list())

    def test_unknown_backup_is_404(self, api):
        client, _ctx = api
        headers = full_access(client)
        assert client.post("/api/v1/backups/nope/verify", headers=headers).status_code == 404
        assert client.post("/api/v1/backups/nope/restore", json={}, headers=headers).status_code == 404


class TestThreatIntelApi:
    def test_status_and_lookups_without_a_provider(self, api):
        client, _ctx = api
        headers = full_access(client)
        status = client.get("/api/v1/threatintel/status", headers=headers).get_json()
        assert status["enabled"] is False and status["lookups"] == 0
        assert client.get("/api/v1/threatintel/lookup/192.168.1.5", headers=headers).status_code == 400
        assert client.get("/api/v1/threatintel/lookup/8.8.8.8", headers=headers).status_code == 409
        assert "threat_intel" in client.get("/api/v1/diagnostics", headers=headers).get_json()


class TestDeviceTraffic:
    def test_device_list_carries_hourly_traffic(self, api):
        """The device list draws one trace per device, so each row brings its own series."""
        client, ctx = api
        headers = full_access(client)

        from sentrypi.core.models import Device, MetricSnapshot

        now = ctx.clock.now()
        hour = int(now // 3600) * 3600
        ctx.devices.upsert(Device(device_id="dev-traffic", mac="B8:27:EB:00:00:77", first_seen=now, last_seen=now))
        # Older than the window, then two snapshots in one hour and one in the next.
        for ts, sent in ((hour - 40 * 3600, 999), (hour - 7200, 10), (hour - 7100, 5), (hour - 3600, 7)):
            ctx.metrics.upsert(MetricSnapshot("dev-traffic", ts, bytes_out=sent, bytes_in=1, dns_queries=2))

        items = client.get("/api/v1/devices", headers=headers).get_json()
        row = next(d for d in items if d["device_id"] == "dev-traffic")
        assert [(p["ts"], p["bytes_out"]) for p in row["traffic"]["series"]] == [(hour - 7200, 15), (hour - 3600, 7)]
        assert row["traffic"]["series"][0]["dns_queries"] == 4

    def test_recent_hours_survive_a_long_history(self, api):
        """Only the oldest 2000 snapshots used to be read, which hid today's traffic."""
        _client, ctx = api

        from sentrypi.core.models import Device, MetricSnapshot

        now = ctx.clock.now()
        ctx.devices.upsert(Device(device_id="dev-long", mac="B8:27:EB:00:00:78", first_seen=now, last_seen=now))
        for i in range(2100):
            ctx.metrics.upsert(MetricSnapshot("dev-long", now - 30 * 86400 + i * 60, bytes_out=1))
        ctx.metrics.upsert(MetricSnapshot("dev-long", now - 60, bytes_out=42))
        series = ctx.metrics.hourly_traffic(now - 86400, "dev-long")["dev-long"]
        assert [p["bytes_out"] for p in series] == [42]

    def test_live_counters_and_what_home_mode_leaves_out(self, api):
        client, ctx = api
        headers = full_access(client)

        from sentrypi.hal.interfaces import PacketMeta

        now = ctx.clock.now()
        mac = "B8:27:EB:00:00:79"
        ctx.tick(now, packets=[PacketMeta(
            ts=now, src_mac=mac, dst_mac="B8:27:EB:00:00:01", src_ip="192.168.50.79", dst_ip="192.168.50.1",
            proto="tcp", sport=50000, dport=1883, length=600, packets=6, is_outbound=True, flags="ACK")])
        device_id = ctx.devices.get_by_mac(mac).device_id

        def both(mode):
            assert client.post("/api/v1/settings/mode", json={"mode": mode}, headers=headers).status_code == 200
            capture = client.get("/api/v1/capture", headers=headers).get_json()
            row = next(d for d in capture["devices"] if d["device_id"] == device_id)
            return capture, row, client.get(f"/api/v1/devices/{device_id}", headers=headers).get_json()["live"]

        capture, row, live = both("pro")
        assert capture["source"]["simulated"] is True and capture["source"]["analysed"] >= 6
        assert row["packets_out"] == live["packets_out"] == 6
        assert row["services"] == [{"proto": "tcp", "port": 1883, "role": "client", "packets": 6, "bytes": 600}]
        _, row, live = both("layman")
        assert "services" not in row and "services" not in live
        assert row["bytes_out"] == 600

    def test_capture_needs_a_session(self, api):
        client, _ctx = api
        assert client.get("/api/v1/capture").status_code == 401
