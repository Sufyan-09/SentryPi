"""Consent to monitor the network (report 6.17, OBS-16D-01): nothing is heard or scanned without it."""

from __future__ import annotations

import json

import pytest
from tests.unit.test_restart_and_clock import CAMERA, LAPTOP, T0, arp, packet

from sentrypi.app import create_app
from sentrypi.clock import FrozenClock
from sentrypi.context import Application
from sentrypi.core.models import Device, DeviceClass, TrustState
from sentrypi.services.onboarding.consent import CONSENT_TEXT, CONSENT_VERSION

IP = "10.10.10.11"
PASSWORD = "Consent-Password-12345"  # noqa: S105 - a throwaway account


class Wire:
    """A live packet source: what it is given arrives only while it is open."""

    def __init__(self):
        self.running, self.queue, self.starts = False, [], 0

    def start(self):
        self.running, self.starts = True, self.starts + 1

    def stop(self):
        self.running = False

    def arrive(self, *frames):
        if self.running:
            self.queue.extend(frames)

    def drain(self, limit):
        taken, self.queue = self.queue[:limit], self.queue[limit:]
        return taken


@pytest.fixture
def boot(settings):
    """``boot()`` again is a restart on the same database, with a network cable of its own."""
    running = []

    def start(at=T0, **changes):
        while running:
            running.pop().stop()
        app = Application(settings.model_copy(update=changes), clock=FrozenClock(start=at), notify=False)
        app.hal.packet_source = Wire()
        app.start()
        running.append(app)
        return app

    yield start
    while running:
        running.pop().stop()


def heard(app, now=T0 + 1):
    """Whether a frame on the cable reaches the application."""
    mac = f"AA:BB:CC:00:00:{int(now) % 97:02X}"
    app.hal.packet_source.arrive(arp(now, mac, IP))
    app.tick(now)
    return app.devices.get_by_mac(mac) is not None


class TestMonitoring:
    def test_nothing_is_heard_before_consent(self, boot):
        app = boot()
        assert app.is_live and not app.hal.packet_source.running
        assert not heard(app)
        app.tick(T0 + 2, packets=[arp(T0 + 2, CAMERA, IP)])
        assert app.devices.count() == 0, "not even frames that are handed over"
        assert app.capture_status()["state"] == "consent_required"

    def test_it_starts_with_consent_and_stops_with_the_withdrawal(self, boot):
        app = boot()
        assert app.give_consent(actor="owner") and app.hal.packet_source.running
        assert heard(app, T0 + 1)
        app.hal.packet_source.arrive(arp(T0 + 2, LAPTOP, IP))  # on its way when the owner says no
        assert app.withdraw_consent(actor="owner")
        assert not app.hal.packet_source.running and not app.hal.packet_source.queue
        app.tick(T0 + 3)
        assert app.devices.get_by_mac(LAPTOP) is None
        assert not heard(app, T0 + 4)

    def test_what_was_recorded_stays(self, boot):
        app = boot()
        app.give_consent(actor="owner")
        assert heard(app, T0 + 1)
        devices, alerts = app.devices.count(), app.alerts.count()
        app.withdraw_consent(actor="owner")
        app.tick(T0 + 60)
        assert (app.devices.count(), app.alerts.count()) == (devices, alerts)

    def test_no_alert_comes_later_from_what_was_heard_before(self, boot):
        app = boot()
        app.give_consent(actor="owner")
        app.hal.packet_source.arrive(arp(T0, CAMERA, IP))
        app.tick(T0)
        before = app.alerts.count()
        app.withdraw_consent(actor="owner")
        app.give_consent(actor="owner")
        app.hal.packet_source.arrive(arp(T0 + 5, LAPTOP, IP))
        app.tick(T0 + 5)
        assert not [a for a in app.alerts.list(limit=50) if a.rule_id == "SR-20"]
        assert app.alerts.count() >= before

    def test_both_answers_survive_a_restart(self, boot):
        app = boot()
        app.give_consent(actor="owner")
        app = boot(T0 + 100)
        assert app.hal.packet_source.running and heard(app, T0 + 101)
        app.withdraw_consent(actor="owner")
        app = boot(T0 + 200)
        assert app.hal.packet_source.starts == 0 and not heard(app, T0 + 201)

    @pytest.mark.parametrize("old", [{"consent": True, "consent_at": 5.0, "consent_by": "admin"},
                                     {"consent": True, "consent_version": 1}, {"consent": "yes"},
                                     {"completed": True}, {}, [], None])
    def test_an_earlier_installation_is_asked_again(self, boot, old):
        boot().settings_repo.set("onboarding", old)
        app = boot(T0 + 10)
        assert not app.hal.packet_source.running and not heard(app, T0 + 11)
        assert app.scan_blocked_reason()
        app.give_consent(actor="owner")
        assert heard(app, T0 + 12)

    def test_the_earlier_answer_is_kept_as_what_it_was(self, boot):
        app = boot()
        app.settings_repo.set("onboarding", {"consent": True, "consent_at": 5.0, "consent_by": "admin", "completed": True})
        assert app.consent.describe()["consent_outdated"]
        app.give_consent(actor="owner")
        history = app.consent.describe()["consent_history"]
        assert [(h["answer"], h["by"], h["version"]) for h in history] == [
            ("given", "admin", 1), ("given", "owner", CONSENT_VERSION)]
        assert app.settings_repo.get("onboarding")["completed"] is True

    def test_every_answer_is_in_the_history_and_the_audit_chain(self, boot):
        app = boot()
        app.give_consent(actor="owner")
        assert not app.give_consent(actor="other"), "already given"
        app.withdraw_consent(actor="owner")
        assert not app.withdraw_consent(actor="owner"), "nothing left to withdraw"
        app.give_consent(actor="other")
        assert [(h["answer"], h["by"]) for h in app.consent.describe()["consent_history"]] == [
            ("given", "owner"), ("withdrawn", "owner"), ("given", "other")]
        rows = [r for r in app.audit.list() if r["action"] == "monitoring_consent"]
        assert sorted((r["status"], r["actor"]) for r in rows) == [
            ("given", "other"), ("given", "owner"), ("withdrawn", "owner")]
        assert all(set(r["params"]) == {"version"} and not r["device_id"] for r in rows)
        assert app.remediation.verify_audit()["ok"]

    def test_a_restored_backup_does_not_bring_consent_back(self, boot, tmp_path):
        app = boot(backup_dir=tmp_path / "backups")
        app.give_consent(actor="owner")
        backup = app.backups.create_backup()
        app.withdraw_consent(actor="owner")
        assert app.restore_backup(backup.metadata.backup_id, actor="owner").success
        app.tick(T0 + 5)
        assert not app.monitoring_allowed() and not app.hal.packet_source.running
        assert app.consent.describe()["consent_history"][-1]["answer"] == "withdrawn"


class TestEngines:
    @staticmethod
    def line(sid):
        return json.dumps({"timestamp": "2023-11-14T22:13:20.000000+0000", "event_type": "alert", "flow_id": sid,
                           "src_ip": IP, "dest_ip": "203.0.113.9", "proto": "TCP",
                           "alert": {"signature_id": sid, "gid": 1, "signature": f"Test {sid}", "severity": 2,
                                     "category": "Misc", "rev": 1}}) + "\n"

    def test_their_logs_are_read_only_from_consent_on(self, boot, tmp_path):
        eve = tmp_path / "eve.json"
        eve.write_text(self.line(1))
        app = boot(suricata_enabled=True, suricata_eve_log=str(eve))

        def write(sid, now):
            with eve.open("a") as fh:
                fh.write(self.line(sid))
            app.tick(now)

        write(2, T0 + 1)
        app.give_consent(actor="owner")
        app.tick(T0 + 2)
        write(3, T0 + 3)
        app.withdraw_consent(actor="owner")
        write(4, T0 + 4)
        app.give_consent(actor="owner")
        write(5, T0 + 5)
        titles = {a.title for a in app.alerts.list(limit=50) if a.source == "suricata"}
        assert titles == {"Test 3", "Test 5"}


class TestScans:
    def device(self, app):
        app.devices.upsert(Device(device_id="dev-nas", mac="AA:BB:CC:00:11:22", ip="192.168.1.20", vendor="Synology",
                                  device_class=DeviceClass.NAS, trust=TrustState.VERIFIED,
                                  first_seen=T0 - 9 * 86400, last_seen=T0))
        return app.devices.get("dev-nas")

    def test_no_scan_without_it(self, boot, monkeypatch):
        app = boot()
        monkeypatch.setattr(app.scanner.scanner, "syn_scan", lambda *a: pytest.fail("scanned"))
        assert app.scanner.scan_device(self.device(app), now=T0).status == "refused"
        app._scheduled_scan(T0)  # noqa: SLF001
        assert app.last_scheduled_scan["skipped"] == "consent not recorded"

    def test_what_a_running_scan_finds_after_the_withdrawal_is_not_kept(self, boot, monkeypatch):
        app = boot()
        app.give_consent(actor="owner")
        device = self.device(app)

        def scan(ip, ports):
            app.withdraw_consent(actor="owner")
            return {"state": "up", "services": [{"port": 23, "service": "telnet", "product": "x", "version": "1"}]}

        monkeypatch.setattr(app.scanner.scanner, "syn_scan", scan)
        report = app.scanner.scan_device(device, now=T0)
        assert (report.status, report.ports, report.credentials) == ("refused", [], [])


# -- over the API ---------------------------------------------------------------------------


@pytest.fixture
def box(settings):
    app = create_app(settings, scenario="quiet_home", initial_password=PASSWORD, notify=False)
    ctx = app.extensions["sentrypi"]
    ctx.runner.stop()
    ctx.users.set_password_changed(ctx.users.get_by_username("admin")["user_id"]) if hasattr(
        ctx.users, "set_password_changed") else ctx.db.execute("UPDATE users SET must_change=0")
    yield app, ctx
    ctx.stop()


def sign_in(app):
    client = app.test_client()
    assert client.post("/api/v1/auth/login", json={"username": "admin", "password": PASSWORD}).status_code == 200
    csrf = client.get_cookie("sentrypi_csrf").value
    return client, {"X-CSRF-Token": csrf}


GIVE, WITHDRAW = "/api/v1/onboarding/consent", "/api/v1/onboarding/consent/withdraw"


class TestApi:
    @pytest.mark.parametrize("path", [GIVE, WITHDRAW])
    def test_only_a_signed_in_user_with_the_csrf_token_can_answer(self, box, path):
        app, ctx = box
        assert app.test_client().post(path, json={"accepted": True}).status_code in (401, 403)
        client, _ = sign_in(app)
        assert client.post(path, json={"accepted": True}).status_code == 403
        assert ctx.consent.describe()["consent_history"] == []

    @pytest.mark.parametrize("body", [{}, {"accepted": False}, {"accepted": "yes"}, {"accepted": 1}, [], "true", None])
    def test_only_an_explicit_yes_counts(self, box, body):
        app, ctx = box
        client, headers = sign_in(app)
        assert client.post(GIVE, json=body, headers=headers).status_code == 403
        assert not ctx.consent.given()

    @pytest.mark.parametrize("mode", ["layman", "pro"])
    def test_giving_and_withdrawing_in_both_modes(self, box, mode):
        app, ctx = box
        client, headers = sign_in(app)
        client.post("/api/v1/settings/mode", json={"mode": mode}, headers=headers)
        state = client.get("/api/v1/onboarding/state").get_json()
        assert state["consent"] is False and state["consent_text"] == CONSENT_TEXT
        assert "co-owners" in CONSENT_TEXT and "co-users" in CONSENT_TEXT
        assert client.post(WITHDRAW, json={}, headers=headers).status_code == 409
        assert client.post(GIVE, json={"accepted": True}, headers=headers).status_code == 200
        assert client.get("/api/v1/onboarding/state").get_json()["consent_by"] == "admin"
        assert client.post(WITHDRAW, json={}, headers=headers).status_code == 200
        state = client.get("/api/v1/onboarding/state").get_json()
        assert (state["consent"], state["consent_by"], state["monitoring_allowed"]) == (False, None, False)
        assert [h["answer"] for h in state["consent_history"]] == ["given", "withdrawn"]
        assert not ctx.hal.packet_source.running
        rows = {r["id"]: r for r in client.get("/api/v1/services").get_json()["services"]}
        assert rows["capture"]["state"] == "unavailable" and "confirmed" in rows["capture"]["summary"]

    def test_another_session_or_mode_changes_nothing_about_it(self, box):
        app, ctx = box
        (one, h1), (two, h2) = sign_in(app), sign_in(app)
        one.post(GIVE, json={"accepted": True}, headers=h1)
        two.post(WITHDRAW, json={}, headers=h2)
        for mode in ("pro", "layman"):
            one.post("/api/v1/settings/mode", json={"mode": mode}, headers=h1)
            assert not ctx.consent.given()
        one.post("/api/v1/auth/logout", json={}, headers=h1)
        assert not ctx.consent.given()
        assert one.post(GIVE, json={"accepted": True}, headers=h1).status_code in (401, 403)
        assert not ctx.consent.given()

    def test_scans_are_refused_after_the_withdrawal(self, box):
        app, _ctx = box
        client, headers = sign_in(app)
        assert client.post("/api/v1/scan/run", json={}, headers=headers).status_code == 403
        client.post(GIVE, json={"accepted": True}, headers=headers)
        client.post(WITHDRAW, json={}, headers=headers)
        assert client.post("/api/v1/scan/run", json={}, headers=headers).status_code == 403

    def test_setup_cannot_be_finished_without_it(self, box):
        app, ctx = box
        client, headers = sign_in(app)
        ctx.settings_repo.set("onboarding", {"consent": True})  # an answer to the earlier wording
        assert client.post("/api/v1/onboarding/complete", json={"mode": "pro"}, headers=headers).status_code == 403

    def test_before_signing_in_nobody_is_named(self, box):
        app, ctx = box
        ctx.give_consent(actor="admin")
        body = app.test_client().get("/api/v1/onboarding/state").get_json()
        assert body["consent"] is True and not {"consent_by", "consent_at", "consent_history"} & set(body)


def test_example_data_needs_no_consent_but_stops_with_a_withdrawal(application):
    assert not application.is_live and application.monitoring_allowed()
    application.give_consent(actor="owner")
    application.withdraw_consent(actor="owner")
    assert not application.monitoring_allowed()
    assert application.tick(application.clock.now() + 600).packets == 0


def test_ordinary_traffic_needs_it_too(boot):
    app = boot()
    app.tick(T0, packets=[packet(T0, CAMERA, IP)])
    assert app.traffic.totals()["packets"] == 0


class TestTheWording:
    """D02: both dashboards say the same rules, and nothing that is not so."""

    @pytest.fixture
    def told(self, box):
        app, _ctx = box
        client, headers = sign_in(app)

        def ask(mode):
            client.post("/api/v1/settings/mode", json={"mode": mode}, headers=headers)
            return client.get("/api/v1/onboarding/state").get_json()
        return ask

    def test_each_dashboard_has_its_own_words_for_one_policy(self, told):
        home, pro = told("layman"), told("pro")
        assert home["consent_details"] != pro["consent_details"]
        assert home["consent_text"] == pro["consent_text"] == CONSENT_TEXT
        assert home["consent_wording"] == pro["consent_wording"] == CONSENT_VERSION

    @pytest.mark.parametrize("mode", ["layman", "pro"])
    @pytest.mark.parametrize("topic", [
        ("encrypted",), ("suricata",), ("withdraw",), ("block",), ("stay", "remain"), ("own permission", "permission for each"),
        ("not verified", "cannot check whether"), ("does not start again", "does not bring it back")])
    def test_every_topic_is_covered(self, told, mode, topic):
        text = " ".join(told(mode)["consent_details"]).lower()
        assert any(words in text for words in topic), topic

    @pytest.mark.parametrize("mode", ["layman", "pro"])
    def test_no_claim_about_the_law_and_none_that_engines_always_stop(self, told, mode):
        text = " ".join(told(mode)["consent_details"]).lower()
        assert not [w for w in ("gdpr", "compliant", "compliance", "legally", "lawful", "certified") if w in text]
        assert "go on until somebody stops them" in text or "without it they go on" in text

    def test_home_needs_no_technical_words(self, told):
        text = " ".join(told("layman")["consent_details"])
        assert not [w for w in ("ARP", "TLS", "MAC ", "mDNS", "payload", "NVD", "IPv6", "ingestion") if w in text]
