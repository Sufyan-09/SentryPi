"""The security contract of active scanning and remediation, over HTTP.

Every condition has its own test, so a failure names the one that broke. Scanner and firewall
are the mock hardware layer: nothing here scans a network or changes a rule.

Findings of the independent test register: DEF-14B-01, DEF-14B-02, DEF-14B-03, OBS-14C-01.
"""

from __future__ import annotations

import subprocess
import threading
import time

import pytest

from sentrypi.core.models import DeviceClass, TrustState
from sentrypi.hal.errors import HalError, HalTimeout
from sentrypi.services.onboarding.consent import CONSENT_VERSION

DAY = 86400
CAMERA = "AA:00:00:00:00:01"
CAMERA_IP = "192.168.1.50"
TARGET = "84:0D:8E:AA:BB:CC"
FIRST, SECOND = "First-Password-123", "Second-Password-456"


class Appliance:
    """A signed-in browser (session cookie and CSRF token) and the appliance behind it."""

    def __init__(self, app) -> None:
        self.app, self.ctx = app, app.extensions["sentrypi"]
        self.client = app.test_client()
        self.login(self.client, FIRST)
        self.post("auth/change-password", current=FIRST, new=SECOND)

    @staticmethod
    def login(client, password=SECOND):
        assert client.post("/api/v1/auth/login",
                           json={"username": "admin", "password": password}).status_code == 200

    @property
    def csrf(self) -> dict[str, str]:
        return {"X-CSRF-Token": self.client.get_cookie("sentrypi_csrf").value}

    def post(self, path, headers=None, **body):
        return self.client.post(f"/api/v1/{path}", json=body, headers=self.csrf if headers is None else headers)

    @property
    def session_id(self) -> str:
        return self.ctx.auth.authenticate(self.client.get_cookie("sentrypi_session").value).session_id

    @property
    def scans(self) -> list[str]:
        return self.ctx.hal.scanner.calls

    @property
    def enforced(self) -> list[dict]:
        return self.ctx.hal.bridge.calls

    def consent(self, given=True):
        self.ctx.consent.permits.write("monitoring", "g")
        self.ctx.settings_repo.set("onboarding", {"consent": given, "consent_version": CONSENT_VERSION,
                                                  "consent_grant": "g"})

    def allow(self, device, *, nightly=True):
        """The permission to scan this device. That it is needed is tested in test_scan_permission.py."""
        now = self.ctx.clock.now()
        self.ctx.scan_permissions.permits.write(f"scan-{device.device_id}", "g")
        self.ctx.settings_repo.set("scan_permissions", {
            **self.ctx.settings_repo.get("scan_permissions", {}),
            device.device_id: {"grant": "g", "mac": device.mac, "by": "admin", "at": now - 1, "until": now + DAY,
                               "nightly": nightly}})

    def device(self, mac=CAMERA, ip=CAMERA_IP, *, age=3 * DAY, seen=60, permitted=True, **fields):
        now = self.ctx.clock.now()
        self.ctx.devices.ensure(mac, ip=ip, ts=now - age, **fields)
        self.ctx.devices.record_activity([(mac, now - seen, ip)])
        if permitted:
            self.allow(self.ctx.devices.get_by_mac(mac))
        return self.ctx.devices.get_by_mac(mac)

    def request(self, action="block_mac", target=TARGET, **body):
        return self.post("remediation/request", action=action, target=target, **body)

    def confirm(self, requested, token=None, headers=None):
        return self.post("remediation/confirm", headers, action_id=requested["action_id"],
                         confirm_token=requested["confirm_token"] if token is None else token)

    def audit(self, action_id) -> list[str]:
        return [row["status"] for row in self.ctx.audit.for_action(action_id)]


@pytest.fixture(scope="module")
def _appliance(tmp_path_factory, config_dir):
    from sentrypi.app import create_app
    from sentrypi.settings import Settings

    data = tmp_path_factory.mktemp("appliance")
    app = create_app(
        Settings(data_dir=data, db_path=data / "sentrypi.db", env="dev", hal="mock", cache_backend="memory",
                 llm_mode="template", config_dir=config_dir, secret_key="k" * 40),
        simulate=True, scenario=None, notify=False, initial_password=FIRST,
    )
    ctx = app.extensions["sentrypi"]
    ctx.runner.stop()
    ctx.runner.join(timeout=5)
    ctx.scanner.cve.enabled = False
    for limiter in app.extensions.get("limiter") or ():
        limiter.enabled = False  # ten requests a minute, for all the tests that share this one
    yield Appliance(app)
    ctx.stop()


@pytest.fixture
def box(_appliance, monkeypatch):
    """The shared appliance without devices, consent, scans or enforcement."""
    from sentrypi.hal.mock.drivers import MockBridge, MockScanner

    ctx = _appliance.ctx
    monkeypatch.setattr(ctx.hal, "scanner", MockScanner())
    monkeypatch.setattr(ctx.scanner, "scanner", ctx.hal.scanner)
    monkeypatch.setattr(ctx.hal, "bridge", MockBridge())
    monkeypatch.setattr(ctx.bridge, "bridge", ctx.hal.bridge)
    for table in ("devices", "cve_findings", "device_credentials_found", "alerts", "pending_actions"):
        ctx.db.execute(f"DELETE FROM {table}")
    monkeypatch.setattr(ctx.hal.scanner, "stop_when", ctx._scan_must_stop)
    ctx.settings_repo.set("scan_permissions", {})
    _appliance.consent(False)
    return _appliance


# ---------------------------------------------------------------------------
class TestScanConsent:
    """DEF-14B-01."""

    def test_a_manual_scan_needs_ownership_consent(self, box):
        device = box.device()
        answer = box.post("scan/run", device_id=device.device_id)
        assert answer.status_code == 403 and answer.get_json()["error"]["code"] == "consent_required"
        assert box.scans == []

    def test_so_does_a_scan_of_every_device(self, box):
        box.device()
        assert box.post("scan/run").status_code == 403
        assert box.scans == []

    def test_the_scanner_itself_refuses_whoever_calls_it(self, box):
        report = box.ctx.scanner.scan_device(box.device(), now=box.ctx.clock.now())
        assert (report.status, report.scanned) == ("refused", False) and box.scans == []

    def test_with_consent_the_device_is_scanned(self, box):
        device = box.device()
        assert box.post("onboarding/consent", accepted=True).status_code == 200
        report = box.post("scan/run", device_id=device.device_id).get_json()["reports"][0]
        assert (report["status"], report["scanned"], report["skipped_reason"]) == ("completed", True, "")
        assert box.scans == [CAMERA_IP]

    @pytest.mark.parametrize("headers", [{}, {"X-CSRF-Token": "wrong"}])
    def test_the_csrf_token_is_required(self, box, headers):
        box.consent()
        box.device()
        assert box.post("scan/run", headers).status_code == 403 and box.scans == []

    def test_a_session_is_required(self, box):
        box.consent()
        box.device()
        answer = box.app.test_client().post("/api/v1/scan/run", json={}, headers={"Authorization": "Bearer junk"})
        assert answer.status_code == 401 and box.scans == []


class TestScanScope:
    """DEF-14B-02, and the other targets that must not reach the scanner."""

    @pytest.mark.parametrize("ip", [
        "192.0.2.22", "8.8.8.8", "127.0.0.1", "169.254.10.1", "224.0.0.1", "255.255.255.255", "0.0.0.0",
        "172.15.255.255", "172.32.0.0", "192.169.0.1", "11.0.0.0", "100.128.0.0",
    ])
    def test_an_address_outside_the_lan_is_refused(self, box, ip):
        box.consent()
        report = box.post("scan/run", device_id=box.device(ip=ip).device_id).get_json()["reports"][0]
        assert report["status"] == "refused" and "not a private LAN address" in report["skipped_reason"]
        assert box.scans == []

    @pytest.mark.parametrize("ip", ["10.0.0.1", "172.16.0.1", "172.31.255.254", "192.168.255.254", "100.64.0.1"])
    def test_every_private_range_is_allowed(self, box, ip):
        box.consent()
        box.post("scan/run", device_id=box.device(ip=ip).device_id)
        assert box.scans == [ip]

    def test_the_owner_can_narrow_the_scope(self, box, monkeypatch):
        from sentrypi.services.nmap import parse_scan_networks

        monkeypatch.setattr(box.ctx.scanner, "networks", parse_scan_networks("10.10.10.0/24"))
        box.consent()
        inside, outside = box.device(ip="10.10.10.11"), box.device("AA:00:00:00:00:02", "10.10.11.11")
        box.post("scan/run", device_id=inside.device_id)
        report = box.post("scan/run", device_id=outside.device_id).get_json()["reports"][0]
        assert "SENTRYPI_SCAN_NETWORKS" in report["skipped_reason"] and box.scans == ["10.10.10.11"]

    @pytest.mark.parametrize("body", [{"device_id": ""}, {"device_id": None}, {"device_id": ["x"]}, {"ip": "8.8.8.8"}])
    def test_an_unclear_target_does_not_become_a_scan_of_everything(self, box, body):
        box.consent()
        box.device()
        assert box.post("scan/run", **body).status_code == 400 and box.scans == []

    @pytest.mark.parametrize("raw", ["{bad", "[]", '"dev-1"', "null"])
    def test_nor_does_an_unreadable_body(self, box, raw):
        box.consent()
        box.device()
        answer = box.client.post("/api/v1/scan/run", data=raw, content_type="application/json", headers=box.csrf)
        assert answer.status_code == 400 and box.scans == []

    def test_an_unknown_device_is_an_error(self, box):
        box.consent()
        assert box.post("scan/run", device_id="dev-nope").status_code == 404

    def test_an_address_that_passed_to_another_device_is_stale(self, box):
        box.consent()
        old = box.device(seen=3600)
        new = box.device("AA:00:00:00:00:02", CAMERA_IP, seen=60)
        reports = {r["device_id"]: r for r in box.post("scan/run").get_json()["reports"]}
        assert "may be using it now" in reports[old.device_id]["skipped_reason"]
        assert reports[new.device_id]["scanned"] is True and box.scans == [CAMERA_IP]

    def test_a_record_read_before_the_address_changed_is_stale(self, box):
        box.consent()
        before = box.device()
        box.device(ip="192.168.1.51")
        report = box.ctx.scanner.scan_device(before, now=box.ctx.clock.now())
        assert "address changed" in report.skipped_reason and box.scans == []

    def test_a_device_that_was_removed_is_not_scanned(self, box):
        box.consent()
        gone = box.device()
        box.ctx.db.execute("DELETE FROM devices")
        assert box.ctx.scanner.scan_device(gone, now=box.ctx.clock.now()).status == "refused"
        assert box.scans == []

    @pytest.mark.parametrize(("trust", "age", "why"), [
        (TrustState.FRAGILE, 3 * DAY, "fragile"), (TrustState.IGNORED, 3 * DAY, "ignored"),
        (TrustState.NEW, DAY - 60, "listen-only"),
    ])
    def test_a_manual_scan_leaves_out_what_the_nightly_one_does(self, box, trust, age, why):
        box.consent()
        device = box.device(age=age)
        box.ctx.devices.set_trust(device.device_id, trust)
        report = box.post("scan/run", device_id=device.device_id).get_json()["reports"][0]
        assert report["status"] == "refused" and why in report["skipped_reason"] and box.scans == []


class TestScanFailure:
    """DEF-14B-03."""

    @pytest.mark.parametrize("error", [
        OSError("exec format error"), subprocess.TimeoutExpired("nmap", 30), TimeoutError(), ValueError("bad"),
        HalError("nmap scan failed"), HalTimeout("nmap did not finish"),
    ], ids=lambda e: type(e).__name__)
    def test_it_is_reported_and_leaves_no_finding(self, box, monkeypatch, error):
        def fail(*_args, **_kwargs):
            raise error

        monkeypatch.setitem(box.app.config, "PROPAGATE_EXCEPTIONS", True)
        monkeypatch.setattr(box.ctx.hal.scanner, "syn_scan", fail)
        box.consent()
        device = box.device()
        answer = box.post("scan/run", device_id=device.device_id)
        report = answer.get_json()["reports"][0]
        assert answer.status_code == 200
        assert (report["status"], report["scanned"], report["findings"]) == ("failed", False, [])
        assert report["skipped_reason"] and "nmap'" not in report["skipped_reason"]
        self.nothing_stored(box, device)

    @pytest.mark.parametrize("result", [
        None, {"state": "down", "services": []}, {"state": "unknown", "services": []},
        {"state": "up", "services": [{"port": 80, "product": "lighttpd", "version": "1"}, {"port": "x"}]},
        {"state": "up", "services": [{"port": 80, "product": "lighttpd", "version": "1"}, {"port": 70000}]},
        {"state": "up", "services": [{}]},
    ])
    def test_an_answer_that_says_nothing_is_not_a_clean_scan(self, box, monkeypatch, result):
        monkeypatch.setattr(box.ctx.hal.scanner, "syn_scan", lambda *_a, **_k: result)
        box.consent()
        device = box.device()
        report = box.post("scan/run", device_id=device.device_id).get_json()["reports"][0]
        assert (report["status"], report["scanned"]) == ("failed", False)
        self.nothing_stored(box, device)

    @staticmethod
    def nothing_stored(box, device):
        assert box.ctx.cve_repo.for_device(device.device_id) == []
        assert box.ctx.cve_repo.credentials_for_device(device.device_id) == []
        assert box.ctx.alerts.list() == []

    def test_one_failure_does_not_stop_the_other_devices(self, box, monkeypatch):
        scan = box.ctx.hal.scanner.syn_scan

        def flaky(ip, ports):
            if ip == CAMERA_IP:
                raise OSError("no route")
            return scan(ip, ports)

        monkeypatch.setattr(box.ctx.hal.scanner, "syn_scan", flaky)
        box.consent()
        box.device()
        box.device("AA:00:00:00:00:02", "192.168.1.51")
        assert sorted(r["status"] for r in box.post("scan/run").get_json()["reports"]) == ["completed", "failed"]

    def test_the_nightly_scan_counts_it_as_an_error(self, box, monkeypatch):
        def fail(*_args):
            raise OSError("no nmap")

        monkeypatch.setattr(box.ctx.hal.scanner, "syn_scan", fail)
        box.consent()
        device = box.device()
        box.ctx._scheduled_scan(box.ctx.clock.now())  # noqa: SLF001
        summary = box.ctx.last_scheduled_scan
        assert summary["scanned"] == 0 and list(summary["errors"]) == [device.device_id]

    def test_a_failed_cve_lookup_is_not_no_known_issues(self, box, monkeypatch):
        def fail(_product, _version):
            raise AttributeError("unexpected payload")

        monkeypatch.setattr(box.ctx.scanner.cve, "lookup", fail)
        box.consent()
        report = box.post("scan/run", device_id=box.device().device_id).get_json()["reports"][0]
        assert report["status"] == "completed" and report["findings"] == [] and "failed" in report["cve_error"]


# ---------------------------------------------------------------------------
class TestRemediationAuthorization:
    """OBS-14C-01: the combined assertion, one condition at a time."""

    def test_an_unauthenticated_request_is_refused(self, box):
        stranger = box.app.test_client()
        body = {"action": "block_mac", "target": TARGET}
        assert stranger.post("/api/v1/remediation/request", json=body).status_code == 403
        assert stranger.post("/api/v1/remediation/request", json=body,
                             headers={"Authorization": "Bearer junk"}).status_code == 401
        assert box.ctx.pending.list_pending() == [] and box.enforced == []

    @pytest.mark.parametrize("path", ["request", "confirm", "rollback"])
    @pytest.mark.parametrize("headers", [
        {}, {"X-CSRF-Token": "wrong"}, {"Authorization": "Basic cHJveHk6cHc="}, {"Authorization": "Bearer junk"},
    ], ids=["missing", "wrong", "proxy-login", "junk-bearer"])
    def test_the_csrf_token_is_required(self, box, path, headers):
        waiting = box.request().get_json()
        answer = box.post(f"remediation/{path}", headers, action="block_mac", target=TARGET,
                          action_id=waiting["action_id"], confirm_token=waiting["confirm_token"])
        assert answer.status_code == 403 and answer.get_json()["error"]["code"] == "csrf_required"
        assert len(box.ctx.pending.list_pending()) == 1 and box.enforced == []

    @pytest.mark.parametrize("token", ["", "guess", "é", "\ud800", "x" * 10_000])
    def test_an_invalid_confirmation_token_is_refused_and_audited(self, box, token):
        waiting = box.request().get_json()
        answer = box.confirm(waiting, token)
        assert answer.status_code == 409 and answer.get_json()["error"]["code"] == "confirmation_required"
        assert box.audit(waiting["action_id"]) == ["requested", "rejected"] and box.enforced == []

    def test_a_token_is_only_good_for_its_own_action(self, box):
        first, second = box.request().get_json(), box.request(target=CAMERA).get_json()
        assert box.confirm(first, second["confirm_token"]).status_code == 409
        assert box.enforced == []

    def test_only_the_actor_who_asked_may_confirm(self, box):
        other = box.ctx.remediation.request(action="block_mac", target=TARGET, actor="someone-else")
        answer = box.confirm({"action_id": other.action_id, "confirm_token": other.confirm_token})
        assert answer.status_code == 409
        assert box.audit(other.action_id) == ["requested", "rejected"] and box.enforced == []

    def test_the_token_is_shown_to_the_requester_and_never_again(self, box):
        waiting = box.request().get_json()
        for path in ("remediation/pending", "remediation/history"):
            text = box.client.get(f"/api/v1/{path}").get_data(as_text=True)
            assert waiting["action_id"] in text and waiting["confirm_token"] not in text

    @pytest.mark.parametrize(("age", "status"), [(290, 200), (301, 409)])
    def test_a_confirmation_expires_after_five_minutes(self, box, age, status):
        old = box.ctx.remediation.request(action="block_mac", target=TARGET, actor="admin", now=time.time() - age,
                                             session=box.session_id)
        assert box.confirm({"action_id": old.action_id, "confirm_token": old.confirm_token}).status_code == status
        assert len(box.enforced) == (status == 200)

    def test_a_confirmation_works_once(self, box):
        waiting = box.request().get_json()
        assert box.confirm(waiting).status_code == 200
        assert box.confirm(waiting).status_code == 409
        assert [c["op"] for c in box.enforced] == ["block_mac"]
        assert box.audit(waiting["action_id"]) == ["requested", "executed"]

    @pytest.mark.parametrize("raw", ["{bad", "[]", "null"])
    def test_an_unreadable_body_is_refused(self, box, raw):
        for path in ("request", "confirm", "rollback"):
            answer = box.client.post(f"/api/v1/remediation/{path}", data=raw, content_type="application/json",
                                     headers=box.csrf)
            assert answer.status_code == 400
        assert box.enforced == []


class TestRemediationInput:
    @pytest.mark.parametrize(("action", "target", "params"), [
        ("block_mac", TARGET, {"x": 1}), ("block_mac", TARGET, ["x"]), ("rate_limit", CAMERA_IP, {"kbps": "abc"}),
        ("rate_limit", CAMERA_IP, {"kbps": True}), ("rate_limit", CAMERA_IP, {"kbps": 0}),
        ("rate_limit", CAMERA_IP, {"ip": "10.0.0.1"}), ("unblock", TARGET, {}),
        ("unblock", "nonsense", {"original_action": "block_mac"}), ("unblock", TARGET, {"original_action": "remove"}),
        ("unblock", CAMERA_IP, {"original_action": "block_mac"}),
    ])
    def test_wrong_parameters_are_refused_when_asked(self, box, action, target, params):
        answer = box.request(action, target, params=params)
        assert answer.status_code == 400 and answer.get_json()["error"]["code"] == "invalid_target"
        assert box.enforced == []

    def test_an_unblock_reaches_the_inverse_operation(self, box):
        for original, target, op in (("block_mac", TARGET, "unblock_mac"), ("dns_block", "evil.example", "unblock_dns")):
            assert box.confirm(box.request("unblock", target, params={"original_action": original}).get_json()
                               ).status_code == 200
            assert box.enforced[-1]["op"] == op


class TestProtectedTargets:
    @pytest.mark.parametrize("action", ["block_ip", "rate_limit"])
    @pytest.mark.parametrize("ip", ["127.0.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255"])
    def test_an_address_that_is_no_device(self, box, action, ip):
        self.refused(box, action, ip)

    @pytest.mark.parametrize("mac", ["FF:FF:FF:FF:FF:FF", "01:00:5E:00:00:01", "00:00:00:00:00:00"])
    def test_a_mac_that_is_no_device(self, box, mac):
        self.refused(box, "block_mac", mac)

    @pytest.mark.parametrize("domain", ["sentrypi.local", "local", "SentryPi.local."])
    def test_the_consoles_own_name(self, box, domain):
        self.refused(box, "dns_block", domain)

    def test_the_gateway_by_either_address(self, box, monkeypatch):
        monkeypatch.setattr(box.ctx.remediation.guard, "gateways", lambda: {"192.168.1.1"})
        box.device("AA:00:00:00:00:FE", "192.168.1.1")
        self.refused(box, "block_ip", "192.168.1.1")
        self.refused(box, "rate_limit", "192.168.1.1")
        self.refused(box, "block_mac", "AA:00:00:00:00:FE")

    def test_the_appliance_by_either_address(self, box, monkeypatch):
        monkeypatch.setattr(box.ctx.remediation.guard, "own", lambda: {"AA:00:00:00:00:EE"})
        box.device("AA:00:00:00:00:EE", "192.168.1.2")
        self.refused(box, "block_mac", "AA:00:00:00:00:EE")
        self.refused(box, "block_ip", "192.168.1.2")

    def test_the_owners_list(self, box, monkeypatch):
        monkeypatch.setattr(box.ctx.remediation.guard, "listed", frozenset({CAMERA_IP}))
        box.device()
        self.refused(box, "block_mac", CAMERA)

    def test_other_devices_and_internet_addresses_can_be_blocked(self, box):
        box.device()
        for action, target in (("block_mac", CAMERA), ("block_ip", CAMERA_IP), ("block_ip", "203.0.113.9"),
                               ("dns_block", "evil.example")):
            assert box.confirm(box.request(action, target).get_json()).status_code == 200

    def test_a_target_that_became_protected_after_the_request(self, box, monkeypatch):
        waiting = box.request("block_ip", "192.168.1.1").get_json()
        monkeypatch.setattr(box.ctx.remediation.guard, "gateways", lambda: {"192.168.1.1"})
        answer = box.confirm(waiting)
        assert answer.status_code == 400 and answer.get_json()["error"]["code"] == "protected_target"
        assert box.audit(waiting["action_id"]) == ["requested", "refused"] and box.enforced == []
        monkeypatch.setattr(box.ctx.remediation.guard, "gateways", lambda: ())
        assert box.confirm(waiting).status_code == 409, "a refused request stays refused"

    def test_undoing_a_block_is_never_refused(self, box, monkeypatch):
        done = box.request("block_ip", "192.168.1.1").get_json()
        assert box.confirm(done).status_code == 200
        monkeypatch.setattr(box.ctx.remediation.guard, "gateways", lambda: {"192.168.1.1"})
        assert box.request("unblock", "192.168.1.1", params={"original_action": "block_ip"}).status_code == 201
        assert box.post("remediation/rollback", action_id=done["action_id"]).status_code == 200

    @staticmethod
    def refused(box, action, target):
        answer = box.request(action, target)
        assert answer.status_code == 400 and answer.get_json()["error"]["code"] == "protected_target"
        assert box.enforced == [] and box.ctx.pending.list_pending() == []
        assert box.ctx.audit.list(limit=1000) and any(r["status"] == "refused" for r in box.ctx.audit.list(limit=5))


class TestEnforcementFailure:
    @pytest.mark.parametrize("error", [HalError("nft"), HalTimeout("helper"), OSError("socket"), TypeError("bug")],
                             ids=lambda e: type(e).__name__)
    def test_a_block_that_failed_is_reported_and_audited(self, box, monkeypatch, error):
        def fail(_mac):
            raise error

        monkeypatch.setitem(box.app.config, "PROPAGATE_EXCEPTIONS", True)
        monkeypatch.setattr(box.ctx.hal.bridge, "block_mac", fail)
        waiting = box.request().get_json()
        answer = box.confirm(waiting)
        assert answer.status_code == 409 and answer.get_json()["error"]["code"] == "remediation_failed"
        assert ("may still have taken effect" in answer.get_json()["error"]["message"]) == isinstance(error, HalTimeout)
        assert box.audit(waiting["action_id"]) == ["requested", "failed"]
        assert box.confirm(waiting).status_code == 409, "a failed action needs a new request"
        assert box.audit(waiting["action_id"]) == ["requested", "failed"]
        assert box.ctx.audit.verify_chain()[0]

    @pytest.mark.parametrize("error", [HalError("nft"), OSError("socket")], ids=lambda e: type(e).__name__)
    def test_a_rollback_that_failed_is_an_error_and_can_be_retried(self, box, monkeypatch, error):
        done = box.request().get_json()
        box.confirm(done)
        with monkeypatch.context() as broken:
            broken.setattr(box.ctx.hal.bridge, "unblock_mac", lambda _mac: (_ for _ in ()).throw(error))
            answer = box.post("remediation/rollback", action_id=done["action_id"])
        assert answer.status_code == 409 and answer.get_json()["error"]["code"] == "remediation_failed"
        assert box.post("remediation/rollback", action_id=done["action_id"]).status_code == 200
        assert box.audit(done["action_id"]) == ["requested", "executed", "rollback_failed", "rolled_back"]

    def test_a_bridge_that_could_not_be_removed_is_an_error(self, box, monkeypatch):
        monkeypatch.setattr(box.ctx.hal.bridge, "remove", lambda: (_ for _ in ()).throw(HalError("busy")))
        answer = box.post("bridge/deactivate", confirm=True)
        assert answer.status_code == 409 and answer.get_json()["error"]["code"] == "bridge_failed"

    @pytest.mark.parametrize("step", ["confirm", "rollback"])
    def test_simultaneous_calls_apply_once(self, box, monkeypatch, step):
        bridge, svc = box.ctx.hal.bridge, box.ctx.remediation
        action = svc.request(action="block_mac", target=TARGET, actor="admin")

        def confirm():
            return svc.confirm(action.action_id, action.confirm_token, actor="admin")

        def rollback():
            return svc.rollback(action.action_id, actor="admin")

        if step == "rollback":
            confirm()
        op = "block_mac" if step == "confirm" else "unblock_mac"
        apply = getattr(bridge, op)

        def slow(mac):
            time.sleep(0.05)
            apply(mac)

        monkeypatch.setattr(bridge, op, slow)
        start, outcomes = threading.Barrier(5), []

        def call():
            start.wait(timeout=5)
            try:
                outcomes.append((confirm if step == "confirm" else rollback)()["ok"])
            except Exception as exc:  # noqa: BLE001
                outcomes.append(type(exc).__name__)

        threads = [threading.Thread(target=call) for _ in range(5)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)
        assert sorted(outcomes, key=str) == ["ConfirmationRequired"] * 4 + [True]
        assert len(bridge.calls_of(op)) == 1


def test_a_router_in_the_registry_is_the_gateway(box):
    box.device("AA:00:00:00:00:FE", "192.168.1.1", device_class=DeviceClass.ROUTER)
    TestProtectedTargets.refused(box, "block_mac", "AA:00:00:00:00:FE")
