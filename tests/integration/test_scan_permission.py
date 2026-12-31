"""Stage 19C.1, D03 and section 4: probing a device needs its own permission, and stops with it."""

from __future__ import annotations

import sqlite3
import threading
import time

import pytest
from tests.integration.test_active_operations import (
    ask_portscan,
    confirm_portscan,
    count,
    hal_scanner,
)
from tests.integration.test_scan_and_remediation_security import (  # noqa: F401
    CAMERA,
    CAMERA_IP,
    DAY,
    _appliance,
    box,
)

from sentrypi.core.models import TrustState
from sentrypi.hal.errors import HalCancelled
from sentrypi.services.vulnscan.permission import MAX_DAYS

OTHER, OTHER_IP = "AA:00:00:00:00:02", "192.168.1.51"


@pytest.fixture
def camera(box):  # noqa: F811
    """With consent to monitoring, and without a permission to scan."""
    box.consent()
    return box.device(permitted=False)


def give(box, device, **body):  # noqa: F811
    return box.post(f"devices/{device.device_id}/scan-permission", **{"accepted": True, **body})


def take(box, device):  # noqa: F811
    return box.post(f"devices/{device.device_id}/scan-permission/withdraw")


def scan(box, device):  # noqa: F811
    return box.post("scan/run", device_id=device.device_id)


def scanned(box, device):  # noqa: F811
    answer = scan(box, device)
    return answer.status_code == 200 and answer.get_json()["reports"][0]["scanned"]


def log_of(box, action):  # noqa: F811
    return [row for row in reversed(box.ctx.audit.list(limit=50)) if row["action"] == action]


class Night:
    def __init__(self, box):  # noqa: F811
        box.ctx._scheduled_scan(box.ctx.clock.now())  # noqa: SLF001
        self.result = box.ctx.last_scheduled_scan


# ── who may be scanned ───────────────────────────────────────────────────────
class TestDeniedByDefault:
    def test_consent_to_monitoring_is_not_enough(self, box, camera):  # noqa: F811
        answer = scan(box, camera)
        assert answer.status_code == 403 and answer.get_json()["error"]["code"] == "scan_permission_required"
        port = box.post(f"devices/{camera.device_id}/portscan")
        assert port.status_code >= 400 and "permission" in port.get_json()["error"]["message"]
        assert box.post("scan/run").status_code == 403
        Night(box)
        assert box.scans == [] and box.ctx.scan_slot.holder is None
        assert log_of(box, "vulnerability_scan")[-1]["status"] == "refused"

    def test_new_consent_does_not_contain_it_either(self, box, camera):  # noqa: F811
        box.post("onboarding/consent/withdraw")
        box.post("onboarding/consent", accepted=True)
        assert not scanned(box, camera) and box.scans == []

    def test_the_scanner_itself_refuses_whoever_calls_it(self, box, camera):  # noqa: F811
        report = box.ctx.scanner.scan_device(camera, now=box.ctx.clock.now())
        assert (report.status, box.scans) == ("refused", [])

    def test_nor_can_the_driver_be_reached_directly(self, box, camera):  # noqa: F811
        with pytest.raises(HalCancelled):
            box.ctx.hal.scanner.syn_scan(CAMERA_IP, [80])
        assert box.scans == []

    def test_with_permission_the_device_is_scanned(self, box, camera):  # noqa: F811
        answer = give(box, camera)
        assert answer.status_code == 201 and answer.get_json()["scan_permission"]["given"]
        assert box.scans == [], "the permission starts nothing"
        assert scanned(box, camera) and box.scans == [CAMERA_IP]
        assert confirm_portscan(box, ask_portscan(box, camera)).status_code == 202
        box.ctx.port_scans.join(timeout=10)

    def test_one_device_is_not_every_device(self, box, camera):  # noqa: F811
        other = box.device(OTHER, OTHER_IP, permitted=False)
        give(box, camera, nightly=True)
        assert not scanned(box, other)
        reports = {r["device_id"]: r for r in box.post("scan/run").get_json()["reports"]}
        assert reports[camera.device_id]["scanned"] and reports[other.device_id]["status"] == "refused"
        assert "permission" in reports[other.device_id]["skipped_reason"]
        assert set(Night(box).result["skipped"]) == {other.device_id}
        assert set(box.scans) == {CAMERA_IP}

    def test_the_nightly_scan_needs_it_to_be_said(self, box, camera):  # noqa: F811
        give(box, camera)
        assert "nightly" in Night(box).result["skipped"][camera.device_id] and box.scans == []
        give(box, camera, nightly=True)
        assert Night(box).result["scanned"] == 1 and box.scans == [CAMERA_IP]

    def test_every_other_rule_still_holds(self, box, camera):  # noqa: F811
        give(box, camera)
        box.ctx.devices.set_trust(camera.device_id, TrustState.VERIFIED, fragile=True, reason="medical")
        assert not scanned(box, camera)
        assert "never scanned" in give(box, camera).get_json()["error"]["message"]
        young = box.device(OTHER, OTHER_IP, age=3600, permitted=False)
        give(box, young)
        outside = box.device("AA:00:00:00:00:03", "8.8.8.8", permitted=False)
        give(box, outside)
        assert not scanned(box, young) and not scanned(box, outside) and box.scans == []


# ── how long it holds ────────────────────────────────────────────────────────
class TestWhenItEnds:
    def change(self, box, device, **fields):  # noqa: F811
        stored = box.ctx.settings_repo.get("scan_permissions")
        stored[device.device_id].update(fields)
        box.ctx.settings_repo.set("scan_permissions", stored)

    def test_it_is_withdrawn_and_can_be_given_again(self, box, camera):  # noqa: F811
        give(box, camera)
        assert take(box, camera).status_code == 200 and not scanned(box, camera)
        assert take(box, camera).status_code == 409
        give(box, camera)
        assert scanned(box, camera)

    def test_it_expires(self, box, camera):  # noqa: F811
        give(box, camera, days=1)
        now = box.ctx.clock.now()
        self.change(box, camera, at=now - DAY, until=now)
        assert not scanned(box, camera) and box.scans == []

    def test_a_clock_that_went_back_does_not_make_it_longer(self, box, camera):  # noqa: F811
        give(box, camera, days=1)
        now = box.ctx.clock.now()
        self.change(box, camera, at=now + 5 * DAY, until=now + 6 * DAY)
        assert not scanned(box, camera)

    def test_nor_does_a_record_that_somebody_stretched(self, box, camera):  # noqa: F811
        give(box, camera)
        self.change(box, camera, until=box.ctx.clock.now() + (MAX_DAYS + 5) * DAY)
        assert not scanned(box, camera)

    def test_it_ends_with_the_consent_to_monitoring_and_does_not_come_back(self, box, camera):  # noqa: F811
        give(box, camera)
        box.post("onboarding/consent/withdraw")
        box.post("onboarding/consent", accepted=True)
        assert not scanned(box, camera) and box.scans == []
        assert log_of(box, "scan_permission")[-1]["status"] == "withdrawn"

    def test_it_is_for_the_device_and_not_for_its_record_or_address(self, box, camera):  # noqa: F811
        give(box, camera)
        box.ctx.db.execute("UPDATE devices SET mac='AA:00:00:00:00:99' WHERE device_id=?", (camera.device_id,))
        assert not scanned(box, camera)
        box.ctx.db.execute("DELETE FROM devices")
        newcomer = box.device(OTHER, CAMERA_IP, permitted=False)
        assert not scanned(box, newcomer) and box.scans == []

    def test_its_new_address_is_scanned_and_never_the_old_one(self, box, camera):  # noqa: F811
        give(box, camera)
        now = box.ctx.clock.now()
        box.ctx.devices.record_activity([(CAMERA, now, OTHER_IP)])
        assert scanned(box, camera) and box.scans == [OTHER_IP]

    @pytest.mark.parametrize("record", ["x", None, {}, {"grant": 5}, {"grant": "g"}, {"grant": "g", "at": "a", "until": 9e9}])
    def test_a_damaged_record_is_no_permission(self, box, camera, record):  # noqa: F811
        box.ctx.permits.write(f"scan-{camera.device_id}", "g")
        box.ctx.settings_repo.set("scan_permissions", {camera.device_id: record})
        assert not scanned(box, camera) and box.scans == []
        box.ctx.settings_repo.set("scan_permissions", record)
        assert not scanned(box, camera)

    def test_a_record_without_its_permit_is_none(self, box, camera):  # noqa: F811
        give(box, camera)
        box.ctx.permits.remove(f"scan-{camera.device_id}")
        assert not scanned(box, camera)


# ── how it is given ──────────────────────────────────────────────────────────
class TestGivingIt:
    @pytest.mark.parametrize("body", [
        {"days": 0}, {"days": MAX_DAYS + 1}, {"days": True}, {"days": "30"}, {"days": 1.5}, {"days": None},
        {"nightly": "yes"}, {"nightly": None}, {"every_device": True}, {"mac": OTHER}])
    def test_only_clear_requests(self, box, camera, body):  # noqa: F811
        assert give(box, camera, **body).status_code == 400 and not scanned(box, camera)

    @pytest.mark.parametrize("body", [{}, {"accepted": False}, {"accepted": "true"}, {"accepted": 1}])
    def test_only_an_explicit_yes(self, box, camera, body):  # noqa: F811
        answer = box.post(f"devices/{camera.device_id}/scan-permission", **body)
        assert answer.status_code == 403 and not scanned(box, camera)

    @pytest.mark.parametrize("path", ["scan-permission", "scan-permission/withdraw"])
    def test_only_a_signed_in_user_with_the_csrf_token(self, box, camera, path):  # noqa: F811
        url = f"devices/{camera.device_id}/{path}"
        if "withdraw" in path:
            give(box, camera)
        assert box.post(url, {}, accepted=True).status_code == 403
        assert box.post(url, {"X-CSRF-Token": "wrong"}, accepted=True).status_code == 403
        nobody = box.app.test_client().post(f"/api/v1/{url}", json={"accepted": True})
        assert nobody.status_code in (401, 403)
        assert scanned(box, camera) is ("withdraw" in path)

    def test_not_without_consent_to_monitoring_and_not_for_nobody(self, box):  # noqa: F811
        device = box.device(permitted=False)
        assert give(box, device).status_code == 409
        box.consent()
        assert box.post("devices/nope/scan-permission", accepted=True).status_code == 404
        assert not scanned(box, device)

    def test_who_and_when_is_written_down(self, box, camera):  # noqa: F811
        give(box, camera, days=7, nightly=True)
        take(box, camera)
        given, ended = log_of(box, "scan_permission")[-2:]
        assert [given["status"], ended["status"]] == ["given", "withdrawn"]
        assert given["actor"] == ended["actor"] == "admin" and given["device_id"] == camera.device_id
        assert box.ctx.audit.verify_chain()[0]

    @pytest.mark.parametrize("mode", ["layman", "pro"])
    def test_both_modes_show_and_change_the_same(self, box, camera, mode):  # noqa: F811
        box.post("settings/mode", mode=mode)
        give(box, camera, days=7)
        listed = box.client.get("/api/v1/scan/permissions").get_json()
        shown = next(d for d in listed["devices"] if d["device_id"] == camera.device_id)
        detail = box.client.get(f"/api/v1/devices/{camera.device_id}").get_json()["scan_permission"]
        for view in (shown, detail):
            assert view["given"] and view["given_by"] == "admin" and view["nightly"] is False
            assert view["until_ts"] - view["given_ts"] == 7 * DAY
        text = str(listed)
        assert (CAMERA not in text or mode == "pro") and "grant" not in text and listed["details"]
        assert take(box, camera).status_code == 200
        assert not scanned(box, camera)


# ── a scan that is running ───────────────────────────────────────────────────
class Slow:
    """An Nmap that runs until it is told to stop, and asks as the real driver does."""

    def __init__(self, box, monkeypatch):  # noqa: F811
        self.runs, self.release, self.ended = threading.Event(), threading.Event(), []
        scanner, real = box.ctx.hal.scanner, box.ctx.hal.scanner.syn_scan

        def syn_scan(ip, ports, timeout_s=30):
            found = real(ip, ports)
            self.runs.set()
            end = time.monotonic() + 20
            while not self.release.is_set() and time.monotonic() < end:
                why = scanner.stop_when(ip)
                if why:
                    self.ended.append(why)
                    raise HalCancelled(why)
                time.sleep(0.02)
            return found

        monkeypatch.setattr(scanner, "syn_scan", syn_scan)
        monkeypatch.setattr(box.ctx.port_scans.adapter, "_scanner", hal_scanner(scanner))


class TestCancelling:
    def start(self, box, monkeypatch, *devices):  # noqa: F811
        slow, reports = Slow(box, monkeypatch), []
        thread = threading.Thread(target=lambda: reports.extend(box.ctx.run_scan(list(devices), actor="admin")))
        thread.start()
        assert slow.runs.wait(10)
        return slow, thread, reports

    @pytest.mark.parametrize("ending", ["permission", "consent", "address", "stopping", "unreadable"])
    def test_it_stops_and_leaves_nothing_behind(self, box, camera, monkeypatch, ending):  # noqa: F811
        give(box, camera)
        slow, thread, reports = self.start(box, monkeypatch, camera)
        with monkeypatch.context() as patch:
            if ending == "permission":
                assert take(box, camera).status_code == 200
            elif ending == "consent":
                assert box.post("onboarding/consent/withdraw").status_code == 200
            elif ending == "address":
                box.ctx.devices.record_activity([(CAMERA, box.ctx.clock.now(), OTHER_IP)])
            elif ending == "stopping":
                stopping = threading.Event()
                stopping.set()
                patch.setattr(box.ctx, "stopping", stopping)
            else:
                patch.setattr(box.ctx.scan_permissions, "refusal", lambda *_a, **_k: 1 / 0)
            thread.join(10)
            assert not thread.is_alive() and len(slow.ended) == 1
        assert reports[0].status == "cancelled" and not reports[0].scanned and reports[0].findings == []
        assert [count(box, t) for t in ("cve_findings", "device_credentials_found", "alerts")] == [0, 0, 0]
        assert box.ctx.scan_slot.holder is None and box.ctx.scan_slot.target is None
        line = log_of(box, "vulnerability_scan")[-1]
        assert line["status"] == "cancelled" and line["error"] and "1 cancelled" in line["result"]

    def test_the_next_scan_can_run(self, box, camera, monkeypatch):  # noqa: F811
        give(box, camera)
        slow, thread, _ = self.start(box, monkeypatch, camera)
        take(box, camera)
        thread.join(10)
        slow.release.set()
        give(box, camera)
        assert scanned(box, camera)

    def test_the_rest_of_a_longer_scan_goes_on(self, box, camera, monkeypatch):  # noqa: F811
        other = box.device(OTHER, OTHER_IP, permitted=False)
        give(box, camera)
        give(box, other)
        slow, thread, reports = self.start(box, monkeypatch, camera, other)
        slow.release.clear()
        take(box, camera)
        until = time.monotonic() + 10
        while OTHER_IP not in box.scans and time.monotonic() < until:
            time.sleep(0.02)
        slow.release.set()
        thread.join(10)
        assert [r.status for r in reports] == ["cancelled", "completed"]

    def test_and_ends_as_a_whole_with_the_consent(self, box, camera, monkeypatch):  # noqa: F811
        other = box.device(OTHER, OTHER_IP, permitted=False)
        give(box, camera)
        give(box, other)
        _, thread, reports = self.start(box, monkeypatch, camera, other)
        box.post("onboarding/consent/withdraw")
        thread.join(10)
        assert [r.status for r in reports] == ["cancelled", "refused"] and box.scans == [CAMERA_IP]

    def test_a_port_scan_is_cancelled_too(self, box, camera, monkeypatch):  # noqa: F811
        give(box, camera)
        asked = ask_portscan(box, camera)
        slow = Slow(box, monkeypatch)
        assert confirm_portscan(box, asked).status_code == 202 and slow.runs.wait(10)
        take(box, camera)
        box.ctx.port_scans.join(timeout=10)
        run = box.ctx.port_scans.get(asked[0])
        assert run["status"] == "cancelled" and run["open_ports"] == [] and count(box, "alerts") == 0
        assert box.ctx.scan_slot.holder is None and log_of(box, "port_scan")[-1]["status"] == "cancelled"

    def test_a_port_scan_that_was_asked_for_before_the_end_does_not_begin(self, box, camera):  # noqa: F811
        give(box, camera)
        asked = ask_portscan(box, camera)
        take(box, camera)
        confirm_portscan(box, asked)
        box.ctx.port_scans.join(timeout=10)
        assert box.scans == [] and box.ctx.scan_slot.holder is None


# ── storage that fails, and old copies ───────────────────────────────────────
class TestStorage:
    def test_a_withdrawal_counts_although_the_database_fails(self, box, camera):  # noqa: F811
        give(box, camera)
        ctx = box.ctx
        ctx.db.raw.execute("PRAGMA query_only=ON")
        try:
            with pytest.raises(sqlite3.Error):
                ctx.scan_permissions.withdraw(camera.device_id, actor="admin", now=ctx.clock.now())
            assert ctx.scan_permissions.refusal(camera, ctx.clock.now())
            assert ctx.scan_permissions.survives_restart(camera.device_id)
        finally:
            ctx.db.raw.execute("PRAGMA query_only=OFF")
        again = type(ctx.scan_permissions)(ctx.settings_repo, ctx.audit, ctx.permits)  # as after a restart
        assert again.refusal(camera, ctx.clock.now()) and not again.unsaved
        ctx.scan_permissions.retry(ctx.clock.now())
        assert ctx.scan_permissions.unsaved == {} and ctx.settings_repo.get("scan_permissions") == {}

    @pytest.mark.parametrize("permit_fails", [False, True])
    def test_over_the_api_the_failure_is_said(self, box, camera, monkeypatch, permit_fails):  # noqa: F811
        give(box, camera)

        def full(*_args, **_kwargs):
            raise sqlite3.OperationalError("full")

        with monkeypatch.context() as patch:
            patch.setattr(box.ctx.scan_permissions, "_log", full)
            if permit_fails:
                patch.setattr(box.ctx.permits, "remove", lambda _n: (_ for _ in ()).throw(OSError("read-only")))
            answer = take(box, camera)
            assert answer.status_code == 500
            assert ("might bring it back" in answer.get_json()["error"]["message"]) is permit_fails
            assert not scanned(box, camera)
        box.ctx.scan_permissions.retry(box.ctx.clock.now())
        assert box.ctx.scan_permissions.unsaved == {}

    def test_a_permission_that_cannot_be_stored_does_not_count(self, box, camera, monkeypatch):  # noqa: F811
        monkeypatch.setattr(box.ctx.permits, "write", lambda *_a: (_ for _ in ()).throw(OSError("read-only")))
        assert give(box, camera).status_code == 500 and not scanned(box, camera)

    @pytest.mark.parametrize("today", ["withdrawn", "given"])
    def test_a_restored_backup_leaves_the_answer_of_today(self, box, camera, today):  # noqa: F811
        if today == "withdrawn":
            give(box, camera)
        meta = box.ctx.backups.create_backup().metadata
        take(box, camera) if today == "withdrawn" else give(box, camera)
        assert box.ctx.restore_backup(meta.backup_id, actor="admin", session=box.session_id).success
        assert (box.ctx.scan_permissions.refusal(camera, box.ctx.clock.now()) is None) is (today == "given")

    def test_two_answers_at_once_leave_one(self, box, camera):  # noqa: F811
        ctx, failed = box.ctx, []

        def answer(number):
            try:
                for _ in range(10):
                    if number % 2:
                        ctx.scan_permissions.give(camera, actor="a", now=ctx.clock.now())
                    else:
                        ctx.scan_permissions.withdraw(camera.device_id, actor="b", now=ctx.clock.now())
            except Exception as exc:  # noqa: BLE001
                failed.append(exc)

        threads = [threading.Thread(target=answer, args=(n,)) for n in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(20)
        stored = ctx.settings_repo.get("scan_permissions").get(camera.device_id)
        assert failed == [] and (stored or {}).get("grant") == ctx.permits.read(f"scan-{camera.device_id}")
