"""Stage 19C: what reaches the network, the firewall or the database needs its own permission.

Every refusal here also looks at what must not have happened: no packet to a device (``box.scans``),
no call to the bridge (``box.enforced``), no finding and no alert.
"""

from __future__ import annotations

import threading

import pytest
from tests.integration.test_scan_and_remediation_security import (  # noqa: F401
    CAMERA,
    CAMERA_IP,
    SECOND,
    _appliance,
    box,
)

from sentrypi.services.nmap import hal_scanner

OTHER, OTHER_IP = "3c:71:bf:4a:9c:31", "192.168.1.60"


def moved(box, device):  # noqa: F811
    """The device now has another address, and somebody else has its old one."""
    now = box.ctx.clock.now()
    box.ctx.db.execute("UPDATE devices SET ip='192.168.1.99' WHERE device_id=?", (device.device_id,))
    box.ctx.devices.ensure(OTHER, ip=CAMERA_IP, ts=now)
    box.ctx.devices.record_activity([(OTHER, now, CAMERA_IP)])


def count(box, table):  # noqa: F811
    return int(box.ctx.db.scalar(f"SELECT COUNT(*) FROM {table}"))


def log_of(box, action):  # noqa: F811
    return [(e["status"], e["actor"]) for e in reversed(box.ctx.audit.list(limit=5000)) if e["action"] == action]


@pytest.fixture(autouse=True)
def fresh(box):  # noqa: F811
    """The log is append-only and shared: what earlier tests wrote is told apart by the device or count."""
    box.consent(True)
    yield
    box.ctx.port_scans.join(timeout=10)


class Held:
    """A scanner that stops in the middle, so that something can happen meanwhile."""

    def __init__(self, box, monkeypatch):  # noqa: F811
        self.inside, self.go_on = threading.Event(), threading.Event()
        real = box.ctx.hal.scanner.syn_scan

        def scan(ip, ports, timeout_s=30):
            found = real(ip, ports)
            self.inside.set()
            assert self.go_on.wait(20)
            return found

        monkeypatch.setattr(box.ctx.hal.scanner, "syn_scan", scan)
        monkeypatch.setattr(box.ctx.port_scans.adapter, "_scanner", hal_scanner(box.ctx.hal.scanner))


def ask_portscan(box, device):  # noqa: F811
    asked = box.post(f"devices/{device.device_id}/portscan").get_json()
    return asked["scan_id"], asked["confirm_token"]


def confirm_portscan(box, asked, headers=None):  # noqa: F811
    return box.post(f"portscans/{asked[0]}/confirm", headers, confirm_token=asked[1])


class TestConsentEndsDuringAScan:
    def test_a_port_scan_leaves_no_alert(self, box, monkeypatch):  # noqa: F811
        held = Held(box, monkeypatch)
        asked = ask_portscan(box, box.device())
        assert confirm_portscan(box, asked).status_code == 202
        assert held.inside.wait(10)
        box.consent(False)
        held.go_on.set()
        box.ctx.port_scans.join(timeout=10)
        assert box.ctx.port_scans.get(asked[0])["status"] == "cancelled"
        assert count(box, "alerts") == 0

    def test_a_port_scan_of_an_address_that_moved_is_not_this_devices_result(self, box, monkeypatch):  # noqa: F811
        held = Held(box, monkeypatch)
        device = box.device()
        asked = ask_portscan(box, device)
        confirm_portscan(box, asked)
        assert held.inside.wait(10)
        moved(box, device)
        held.go_on.set()
        box.ctx.port_scans.join(timeout=10)
        run = box.ctx.port_scans.get(asked[0])
        assert run["status"] == "cancelled" and run["open_ports"] == [] and count(box, "alerts") == 0

    def test_a_vulnerability_scan_stores_nothing_and_stops_asking(self, box, monkeypatch):  # noqa: F811
        """The lookups take minutes too, and each one tells a service outside what runs here."""
        from sentrypi.services.vulnscan.scanner import CveFinding

        asked = []

        def lookup(product, version):
            asked.append(product)
            box.consent(False)
            return [CveFinding("CVE-2026-1", "high", 8.0, product, version, "2026-01-01", "x", "u")]

        monkeypatch.setattr(box.ctx.scanner.cve, "lookup", lookup)
        report = box.post("scan/run", device_id=box.device().device_id).get_json()["reports"][0]
        assert report["status"] == "cancelled" and report["findings"] == [] and len(asked) == 1
        assert [count(box, t) for t in ("cve_findings", "device_credentials_found", "alerts")] == [0, 0, 0]

    def test_the_nightly_scan_neither(self, box, monkeypatch):  # noqa: F811
        from sentrypi.services.vulnscan.scanner import CveFinding

        box.device()

        def lookup(product, version):
            box.consent(False)
            return [CveFinding("CVE-2026-1", "high", 8.0, product, version, "2026-01-01", "x", "u")]

        monkeypatch.setattr(box.ctx.scanner.cve, "lookup", lookup)
        box.ctx._scheduled_scan(box.ctx.clock.now())
        assert count(box, "cve_findings") == count(box, "alerts") == 0


class TestOneScanAtATime:
    def test_a_second_scan_is_refused_while_one_runs(self, box, monkeypatch):  # noqa: F811
        held = Held(box, monkeypatch)
        device = box.device()
        asked, later = ask_portscan(box, device), ask_portscan(box, device)
        confirm_portscan(box, asked)
        assert held.inside.wait(10)
        sent = len(box.scans)
        for answer in (box.post("scan/run", device_id=device.device_id), confirm_portscan(box, later)):
            assert answer.status_code == 409 and "running" in answer.get_json()["error"]["message"]
        assert len(box.scans) == sent
        held.go_on.set()
        box.ctx.port_scans.join(timeout=10)
        assert box.post("scan/run", device_id=device.device_id).status_code == 200
        assert confirm_portscan(box, later).status_code == 202, "a refusal for this reason does not use it up"

    def test_the_nightly_scan_waits_and_then_asks_again_for_consent(self, box, monkeypatch):  # noqa: F811
        held = Held(box, monkeypatch)
        asked = ask_portscan(box, box.device())
        confirm_portscan(box, asked)
        assert held.inside.wait(10)
        night = threading.Thread(target=box.ctx._scheduled_scan, args=(box.ctx.clock.now(),))
        night.start()
        night.join(0.5)
        assert night.is_alive() and len(box.scans) == 1
        box.consent(False)
        held.go_on.set()
        night.join(20)
        assert not night.is_alive() and len(box.scans) == 1

    def test_a_failure_does_not_hold_the_place(self, box, monkeypatch):  # noqa: F811
        device = box.device()
        with monkeypatch.context() as patch:
            patch.setattr(box.ctx.scanner, "scan_device", lambda *_a, **_k: 1 / 0)
            report = box.post("scan/run", device_id=device.device_id).get_json()["reports"][0]
            assert report["status"] == "failed" and log_of(box, "vulnerability_scan")[-1][0] == "failed"
        assert box.post("scan/run", device_id=device.device_id).status_code == 200


class TestBlocksAreBoundToTheirDevice:
    @pytest.mark.parametrize("action", ["block_ip", "rate_limit"])
    @pytest.mark.parametrize("named", [True, False])
    def test_an_address_that_moved_is_not_blocked(self, box, action, named):  # noqa: F811
        device = box.device()
        body = {"device_id": device.device_id} if named else {}
        asked = box.request(action, CAMERA_IP, **body).get_json()
        moved(box, device)
        assert box.confirm(asked).status_code == 400
        assert box.enforced == [] and box.audit(asked["action_id"]) == ["requested", "refused"]
        assert box.confirm(asked).status_code == 409, "it is used up"

    @pytest.mark.parametrize(("action", "target"), [
        ("block_ip", OTHER_IP), ("rate_limit", OTHER_IP), ("block_mac", OTHER), ("block_ip", "203.0.113.7")])
    def test_a_target_that_is_not_the_named_device(self, box, action, target):  # noqa: F811
        device = box.device()
        assert box.request(action, target, device_id=device.device_id).status_code == 400
        assert box.request(action, target, device_id="dev-nope").status_code == 400
        assert box.enforced == [] and count(box, "pending_actions") == 0

    def test_a_free_address_that_a_device_got_meanwhile(self, box):  # noqa: F811
        asked = box.request("block_ip", CAMERA_IP).get_json()
        box.device()
        assert box.confirm(asked).status_code == 400 and box.enforced == []

    def test_what_did_not_change_is_still_blocked(self, box):  # noqa: F811
        device = box.device()
        for action, target in (("block_ip", CAMERA_IP), ("block_mac", CAMERA), ("rate_limit", CAMERA_IP)):
            asked = box.request(action, target, device_id=device.device_id).get_json()
            assert box.confirm(asked).status_code == 200
        assert [c["op"] for c in box.enforced if "block" in c["op"] or "rate" in c["op"]][:2] == ["block_ip", "block_mac"]
        address = box.request("block_ip", "203.0.113.7").get_json()
        assert box.confirm(address).status_code == 200, "an address outside belongs to no device"


class TestTheConfirmationToken:
    """OBS-14C-01 stays unresolved; each way a token can be wrong has a case of its own."""

    def refused(self, box, answer, asked, status=409):  # noqa: F811
        assert answer.status_code == status, answer.get_json()
        assert box.enforced == []
        assert box.ctx.remediation.pending.get(asked["action_id"]).status in ("pending", "expired")

    @pytest.mark.parametrize("token", ["", "x", "0" * 32, "é", None, 7, [], {"a": 1}, "a" * 100_000])
    def test_a_wrong_token(self, box, token):  # noqa: F811
        asked = box.request(target=box.device().mac).get_json()
        answer = box.post("remediation/confirm", action_id=asked["action_id"], confirm_token=token)
        self.refused(box, answer, asked)
        assert box.confirm(asked).status_code == 200, "the right one still works"

    def test_no_token_and_no_action(self, box):  # noqa: F811
        asked = box.request(target=box.device().mac).get_json()
        self.refused(box, box.post("remediation/confirm", action_id=asked["action_id"]), asked)
        self.refused(box, box.post("remediation/confirm", confirm_token=asked["confirm_token"]), asked)

    def test_another_login_of_the_same_user(self, box):  # noqa: F811
        asked = box.request(target=box.device().mac).get_json()
        second = box.app.test_client()
        box.login(second)
        headers = {"X-CSRF-Token": second.get_cookie("sentrypi_csrf").value}
        self.refused(box, second.post("/api/v1/remediation/confirm", json={
            "action_id": asked["action_id"], "confirm_token": asked["confirm_token"]}, headers=headers), asked)

    def test_a_session_that_was_ended(self, box):  # noqa: F811
        client = box.app.test_client()
        box.login(client)
        headers = {"X-CSRF-Token": client.get_cookie("sentrypi_csrf").value}
        asked = client.post("/api/v1/remediation/request", headers=headers, json={
            "action": "block_mac", "target": box.device().mac}).get_json()
        session = box.ctx.auth.authenticate(client.get_cookie("sentrypi_session").value).session_id
        box.ctx.auth.sessions.revoke(session)
        self.refused(box, client.post("/api/v1/remediation/confirm", headers=headers, json={
            "action_id": asked["action_id"], "confirm_token": asked["confirm_token"]}), asked, 401)

    def test_nobody_signed_in_and_no_csrf_token(self, box):  # noqa: F811
        asked = box.request(target=box.device().mac).get_json()
        body = {"action_id": asked["action_id"], "confirm_token": asked["confirm_token"]}
        self.refused(box, box.app.test_client().post("/api/v1/remediation/confirm", json=body), asked, 403)
        self.refused(box, box.confirm(asked, headers={}), asked, 403)
        self.refused(box, box.confirm(asked, headers={"X-CSRF-Token": "x"}), asked, 403)

    def test_an_expired_one(self, box):  # noqa: F811
        asked = box.request(target=box.device().mac).get_json()
        box.ctx.db.execute("UPDATE pending_actions SET expires_ts=1 WHERE action_id=?", (asked["action_id"],))
        self.refused(box, box.confirm(asked), asked)
        assert box.audit(asked["action_id"])[-1] == "expired"


class TestTheBridge:
    @pytest.mark.parametrize("path", ["bridge/activate", "bridge/deactivate"])
    @pytest.mark.parametrize("body", [{}, {"confirm": False}, {"confirm": "true"}, {"confirm": 1}])
    def test_it_is_not_switched_without_an_explicit_yes(self, box, path, body):  # noqa: F811
        answer = box.post(path, **body)
        assert answer.status_code == 409 and answer.get_json()["error"]["code"] == "confirmation_required"
        assert box.enforced == []

    def test_a_field_that_is_not_known(self, box):  # noqa: F811
        assert box.post("bridge/activate", confirm=True, force=True).status_code == 400 and box.enforced == []

    def test_switching_is_recorded(self, box):  # noqa: F811
        before = len(log_of(box, "bridge_activate")), len(log_of(box, "bridge_deactivate"))
        assert box.post("bridge/activate", confirm=True).status_code == 200
        assert box.post("bridge/deactivate", confirm=True).status_code == 200
        assert log_of(box, "bridge_activate")[before[0]:] == [("requested", "admin"), ("completed", "admin")]
        assert log_of(box, "bridge_deactivate")[before[1]:] == [("requested", "admin"), ("completed", "admin")]

    def test_a_failure_is_recorded_as_one(self, box, monkeypatch):  # noqa: F811
        monkeypatch.setattr(box.ctx.hal.bridge.faults, "enabled", lambda name: name == "bridge.verify_fail")
        box.post("bridge/activate", confirm=True)
        assert log_of(box, "bridge_activate")[-1] == ("failed", "admin")

    def test_two_at_once(self, box, monkeypatch):  # noqa: F811
        inside, go_on = threading.Event(), threading.Event()
        real = box.ctx.hal.bridge.create

        def create(*names):
            inside.set()
            assert go_on.wait(20)
            real(*names)

        monkeypatch.setattr(box.ctx.hal.bridge, "create", create)
        first = threading.Thread(target=box.ctx.switch_bridge, args=(True,), kwargs={"actor": "admin"})
        first.start()
        assert inside.wait(10)
        answer = box.post("bridge/deactivate", confirm=True)
        go_on.set()
        first.join(20)
        assert answer.status_code == 409 and not any(c["op"] == "remove" for c in box.enforced)


class TestWhatIsWrittenDown:
    def test_a_scan(self, box):  # noqa: F811
        before = len(log_of(box, "vulnerability_scan"))
        box.post("scan/run", device_id=box.device().device_id)
        assert log_of(box, "vulnerability_scan")[before:] == [("requested", "admin"), ("completed", "admin")]

    def test_a_scan_that_was_refused(self, box):  # noqa: F811
        box.consent(False)
        assert box.post("scan/run").status_code == 403
        assert log_of(box, "vulnerability_scan")[-1] == ("refused", "admin")

    def test_a_scan_that_cannot_be_written_down_does_not_begin(self, box, monkeypatch):  # noqa: F811
        import sqlite3

        def full(**_fields):
            raise sqlite3.OperationalError("database or disk is full")

        device = box.device()
        monkeypatch.setattr(box.ctx.audit, "append", full)
        monkeypatch.setitem(box.app.config, "PROPAGATE_EXCEPTIONS", False)
        assert box.post("scan/run", device_id=device.device_id).status_code == 500 and box.scans == []

    def test_the_nightly_scan(self, box):  # noqa: F811
        box.device()
        box.ctx._scheduled_scan(box.ctx.clock.now())
        assert log_of(box, "vulnerability_scan")[-2:] == [("requested", "system"), ("completed", "system")]

    def test_a_port_scan_from_the_question_on(self, box):  # noqa: F811
        device = box.device()
        asked = ask_portscan(box, device)
        confirm_portscan(box, asked)
        box.ctx.port_scans.join(timeout=10)
        assert box.audit(asked[0]) == ["requested", "completed"]
        box.ctx.db.execute("UPDATE devices SET fragile=1 WHERE device_id=?", (device.device_id,))
        assert box.post(f"devices/{device.device_id}/portscan").status_code == 409
        assert log_of(box, "port_scan")[-1] == ("refused", "admin")

    def test_a_backup_and_a_refresh_of_the_lists(self, box, monkeypatch):  # noqa: F811
        monkeypatch.setattr(box.ctx.feeds, "refresh_due", lambda now, force=False: [])
        assert box.post("backups").status_code == 201 and box.post("feeds/refresh").status_code == 200
        assert log_of(box, "backup")[-1] == log_of(box, "feeds_refresh")[-1] == ("completed", "admin")

    def test_the_newest_entry_is_first_also_after_the_clock_was_set_back(self, box):  # noqa: F811
        """A small appliance without a clock of its own corrects the time after it has started."""
        now = box.ctx.clock.now()
        for status, ts in (("requested", now + 3600), ("executed", now)):
            box.ctx.audit.append(action_id="ra-clock", action="block_mac", target=CAMERA, actor="admin",
                                 status=status, ts=ts)
        shown = [e["status"] for e in box.ctx.audit.list(limit=2)]
        assert shown == ["executed", "requested"]

    def test_the_chain_holds(self, box):  # noqa: F811
        assert box.ctx.remediation.verify_audit()["ok"]


class TestWhatIsSent:
    """A body that is not what the route expects is the caller's mistake, not a fault of the server."""

    PATHS = ("auth/login", "auth/recovery", "auth/change-password", "auth/totp/confirm", "auth/totp/disable",
             "auth/regenerate-recovery-key", "devices/{id}/portscan", "devices/{id}/verify", "portscans/x/confirm",
             "backups", "settings/mode", "settings/llm", "onboarding/complete", "remediation/confirm",
             "bridge/activate", "scan/run")

    @pytest.mark.parametrize("raw", ['"text"', "[1]", "7", "true"])
    @pytest.mark.parametrize("path", PATHS)
    def test_json_that_is_no_object(self, box, path, raw):  # noqa: F811
        path = path.format(id=box.device().device_id)
        backups = len(box.ctx.backups.list_backups())
        answer = box.client.post(f"/api/v1/{path}", data=raw, content_type="application/json", headers=box.csrf)
        assert answer.status_code == 400, (path, answer.get_json())
        assert box.scans == [] and box.enforced == [] and len(box.ctx.backups.list_backups()) == backups

    def test_a_port_list_that_cannot_be_read_is_not_all_ports(self, box):  # noqa: F811
        path = f"/api/v1/devices/{box.device().device_id}/portscan"
        for raw in ('{"ports": [80]', '{"port": [80]}'):
            assert box.client.post(path, data=raw, content_type="application/json",
                                   headers=box.csrf).status_code == 400

    @pytest.mark.parametrize("word", ["a" * 73, "ä" * 40])
    def test_a_password_that_bcrypt_cannot_take(self, box, word):  # noqa: F811
        answer = box.post("auth/change-password", current=SECOND, new=word)
        assert answer.status_code == 400 and answer.get_json()["error"]["code"] == "weak_password"
        box.login(box.app.test_client())

    def test_a_mode_that_does_not_exist(self, box):  # noqa: F811
        assert box.post("onboarding/complete", mode="root").status_code == 400

    def test_the_word_false_switches_off(self, box):  # noqa: F811
        try:
            assert box.post("settings/llm", enabled="false").get_json()["enabled"] is False
        finally:
            box.post("settings/llm", enabled=True)
