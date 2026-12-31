"""T-UI-02 at the server: what a Home session is given, over every endpoint and the event stream.

The dashboard hides nothing on its own here: these tests read the answers themselves.
"""

from __future__ import annotations

import json
import re
import threading

import pytest
from tests.integration.test_api import api, full_access  # noqa: F401 - fixture reuse

from sentrypi.core.models import Alert, Device, DeviceClass, Severity, TrustState
from sentrypi.services.onboarding.consent import CONSENT_VERSION

TECHNICAL = {
    "rule": r"\bSR-\d\d\b", "technique": r"\bT\d{4}\b", "cve": r"CVE-\d", "address": r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
    "hardware address": r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", "technical line": r"Technical detail:",
}
#: Endpoints that answer about an address the caller has typed in: they repeat it.
ECHOES = ("/api/v1/geoip/", "/api/v1/threatintel/lookup/")
MAC, IP = "AA:BB:CC:00:00:01", "192.168.1.77"


def _found(text: str) -> list[str]:
    return [name for name, pattern in TECHNICAL.items() if re.search(pattern, text, re.I)]


def _device(ctx, **changes) -> Device:
    now = ctx.clock.now()
    device = Device(**{"device_id": "dev-x", "mac": MAC, "ip": IP, "hostname": "Door camera", "vendor": "Acme",
                       "device_class": DeviceClass.CAMERA, "trust": TrustState.VERIFIED,
                       "first_seen": now - 9e5, "last_seen": now, **changes})
    ctx.devices.upsert(device)
    return device


def _alert(ctx) -> Alert:
    alert = Alert(
        alert_id="al-x", ts=ctx.clock.now() - 60, severity=Severity.HIGH, source="rules", rule_id="SR-04",
        title=f"Door camera ({IP}) contacted 203.0.113.9:4444", description=f"SR-04: {MAC} used T1571",
        translation=f"WHAT HAPPENED: It contacted 203.0.113.9.\nTechnical detail: rule SR-04, dst_ip=203.0.113.9, mac={MAC}",
        translation_status="done", device_id="dev-x", device_name=f"Acme {MAC}", mitre=["T1571"],
        evidence={"dst_ip": "203.0.113.9"}, dedup_key="x")
    ctx.alerts.insert(alert)
    return alert


def _seed(ctx) -> Alert:
    ctx.consent.permits.write("monitoring", "g")
    ctx.settings_repo.set("onboarding", {"consent": True, "consent_version": CONSENT_VERSION, "consent_grant": "g", "completed": True})
    _device(ctx)
    ctx.scan_permissions.give(ctx.devices.get("dev-x"), actor="owner", now=ctx.clock.now())
    ctx.cve_repo.add_finding("dev-x", port=80, product="webcam", version="1", cve_id="CVE-2024-1111", severity="high", summary="s")
    alert = _alert(ctx)
    ctx.alerts.add_history("al-x", action="note", actor="admin", detail=f"{IP} looked at SR-04")
    return alert


def _block(client, headers, body):
    asked = client.post("/api/v1/remediation/request", json=body, headers=headers)
    if asked.status_code != 201:
        return asked, None
    done = client.post("/api/v1/remediation/confirm", headers=headers,
                       json={k: asked.get_json()[k] for k in ("action_id", "confirm_token")})
    return asked, done


def test_no_endpoint_gives_home_technical_detail(api):  # noqa: F811
    client, ctx = api
    headers = full_access(client)
    alert = _seed(ctx)
    ctx.tick()
    answers = {}
    asked, done = _block(client, headers, {"action": "block_mac", "device_id": "dev-x"})
    assert (asked.status_code, done.status_code) == (201, 200)
    answers["request a block"], answers["confirm it"] = asked.get_data(as_text=True), done.get_data(as_text=True)

    values = {"device_id": "dev-x", "alert_id": alert.alert_id, "ip": "8.8.8.8", "technique_id": "T1571", "scan_id": "x"}
    checked = 0
    for rule in client.application.url_map.iter_rules():
        if "GET" not in rule.methods or not rule.rule.startswith("/api/") or "stream" in rule.rule:
            continue
        if rule.rule.startswith(ECHOES):
            continue
        response = client.get(re.sub(r"<(?:\w+:)?(\w+)>", lambda m: values[m.group(1)], rule.rule), headers=headers)
        assert response.status_code < 500, rule.rule
        answers[rule.rule] = response.get_data(as_text=True)
        checked += 1
    assert checked > 30
    leaks = {where: _found(text) for where, text in answers.items()}
    assert {where: found for where, found in leaks.items() if found} == {}


def test_professional_still_gets_all_of_it(api):  # noqa: F811
    client, ctx = api
    headers = full_access(client)
    _seed(ctx)
    client.post("/api/v1/settings/mode", json={"mode": "pro"}, headers=headers)
    alert = client.get("/api/v1/alerts", headers=headers).get_json()[0]
    assert (alert["rule_id"], alert["mitre"], alert["evidence"]) == ("SR-04", ["T1571"], {"dst_ip": "203.0.113.9"})
    assert "Technical detail: rule SR-04" in alert["translation"]
    device = client.get("/api/v1/devices/dev-x", headers=headers).get_json()
    assert (device["mac"], device["ip"], device["findings"][0]["cve_id"]) == (MAC, IP, "CVE-2024-1111")
    _block(client, headers, {"action": "block_mac", "target": MAC, "device_id": "dev-x"})
    assert client.get("/api/v1/remediation/history", headers=headers).get_json()[0]["target"] == MAC
    assert client.get("/api/v1/bridge", headers=headers).get_json()["rules"][0]["value"] == MAC
    assert any(r["id"] == "SR-04" for r in client.get("/api/v1/rules", headers=headers).get_json())
    assert client.get("/api/v1/mitre", headers=headers).status_code == 200


def test_scan_results_in_home_name_no_product_port_or_cve(api, monkeypatch):  # noqa: F811
    """Limitation 11 of Stage 16A: ``scan/run`` returned the technical findings to Home."""
    client, ctx = api
    headers = full_access(client)
    _seed(ctx)
    from sentrypi.services.vulnscan.scanner import CveFinding, ScanReport

    finding = CveFinding(cve_id="CVE-2024-1111", severity="high", score=8.1, product="webcam", version="1.0",
                         summary="CVE-2024-1111 in webcam",
                         url="https://nvd.nist.gov/vuln/detail/CVE-2024-1111")
    monkeypatch.setattr(ctx.scanner, "scan_device", lambda device, now: ScanReport(
        device_id=device.device_id, scanned=True, ports=[{"port": 554, "service": "rtsp", "product": "webcam"}], findings=[finding]))
    monkeypatch.setattr(ctx.scanner, "detections_for", lambda *a, **k: [])
    home = client.post("/api/v1/scan/run", json={"device_id": "dev-x"}, headers=headers)
    assert home.status_code == 200
    report = home.get_json()["reports"][0]
    assert report["device_id"] == "dev-x"
    assert report["findings"] == [{"severity": "high", "summary": "a known issue in webcam", "published": ""}]
    assert report["ports"] == [{"service": "rtsp"}]
    assert _found(home.get_data(as_text=True)) == []
    client.post("/api/v1/settings/mode", json={"mode": "pro"}, headers=headers)
    pro = client.post("/api/v1/scan/run", json={"device_id": "dev-x"}, headers=headers).get_json()["reports"][0]
    assert pro["findings"][0]["cve_id"] == "CVE-2024-1111"


# ── blocking by device, for a caller that is not shown the address ───────────


@pytest.mark.parametrize(("action", "target"), [("block_mac", MAC), ("block_ip", IP), ("rate_limit", IP)])
def test_home_acts_on_a_device_without_knowing_its_address(api, action, target):  # noqa: F811
    client, ctx = api
    headers = full_access(client)
    _seed(ctx)
    asked, done = _block(client, headers, {"action": action, "device_id": "dev-x"})
    assert done.status_code == 200, done.get_json()
    assert ctx.remediation.history(limit=1)[0]["target"] == target
    shown = client.get("/api/v1/remediation/history", headers=headers).get_json()[0]
    assert shown["device_name"] == "Door camera"
    assert "target" not in shown
    undone = client.post("/api/v1/remediation/rollback", json={"action_id": asked.get_json()["action_id"]}, headers=headers)
    assert undone.status_code == 200
    assert _found(undone.get_data(as_text=True)) == []


@pytest.mark.parametrize("body", [
    {"action": "block_mac"}, {"action": "block_mac", "device_id": "nobody"}, {"action": "block_mac", "device_id": ["dev-x"]},
    {"action": "block_mac", "device_id": "dev-x", "target": ""}, {"action": "dns_block", "device_id": "dev-x"},
    {"action": "no_such_action", "device_id": "dev-x"},
])
def test_an_unclear_target_is_still_refused(api, body):  # noqa: F811
    client, ctx = api
    headers = full_access(client)
    _seed(ctx)
    asked, _ = _block(client, headers, body)
    assert asked.status_code == 400
    assert ctx.bridge.status()["rules"] == []


def test_naming_the_device_does_not_get_around_the_protection(api, monkeypatch):  # noqa: F811
    client, ctx = api
    headers = full_access(client)
    _seed(ctx)
    monkeypatch.setattr(ctx.remediation.guard, "listed", frozenset({MAC}))
    asked, _ = _block(client, headers, {"action": "block_mac", "device_id": "dev-x"})
    assert asked.status_code == 400
    assert asked.get_json()["error"]["code"] == "protected_target"
    assert _found(asked.get_data(as_text=True)) == []


# ── the event stream ─────────────────────────────────────────────────────────


class _Stream:
    """Reads events from the application's own response, one at a time."""

    def __init__(self, client, headers):
        self.response = client.get("/api/v1/events/stream", headers=headers, buffered=False)
        assert self.response.status_code == 200
        self.chunks = iter(self.response.response)

    def next(self) -> tuple[str, dict]:
        while True:
            chunk = next(self.chunks)
            text = chunk.decode() if isinstance(chunk, bytes) else chunk
            if text.startswith(":"):
                continue
            fields = dict(line.split(": ", 1) for line in text.strip().split("\n") if ": " in line)
            return fields["event"], json.loads(fields["data"])

    def until(self, name: str) -> dict:
        for _ in range(50):
            event, payload = self.next()
            if event == name:
                return payload
        raise AssertionError(f"no {name} event")


def _mode(client, headers, mode):
    # On its own thread: the test client's context belongs to the open stream.
    done = []
    thread = threading.Thread(target=lambda: done.append(client.application.test_client().post(
        "/api/v1/settings/mode", json={"mode": mode}, headers=headers).status_code))
    thread.start()
    thread.join(10)
    assert done == [200]


def test_an_open_stream_follows_the_mode(api):  # noqa: F811
    client, ctx = api
    headers = full_access(client)
    alert = _seed(ctx)
    _mode(client, headers, "pro")
    stream = _Stream(client, headers)
    assert stream.until("hello")["mode"] == "pro"
    ctx.bus.publish("alert.new", alert.to_dict())
    assert stream.until("alert.new")["rule_id"] == "SR-04"
    _mode(client, headers, "layman")
    assert stream.until("session.mode") == {"mode": "layman"}
    ctx.bus.publish("alert.new", alert.to_dict())
    payload = stream.until("alert.new")
    assert payload["alert_id"] == "al-x"
    assert _found(json.dumps(payload)) == []
    stream.response.close()


@pytest.mark.parametrize("ended", ["UPDATE sessions SET revoked = 1", "UPDATE sessions SET expires_ts = 1",
                                   "UPDATE sessions SET last_seen_ts = 1", "DELETE FROM sessions"])
def test_an_open_stream_ends_with_its_session(api, ended):  # noqa: F811
    client, ctx = api
    headers = full_access(client)
    alert = _seed(ctx)
    stream = _Stream(client, headers)
    stream.until("alert.summary")
    ctx.db.execute(ended)
    ctx.bus.publish("alert.new", alert.to_dict())
    events = [stream.next()[0]]
    while events[-1] != "session.ended":
        events.append(stream.next()[0])
    assert "alert.new" not in events
    with pytest.raises(StopIteration):
        next(stream.chunks)


def test_an_open_stream_does_not_keep_the_session_alive(api):  # noqa: F811
    client, ctx = api
    headers = full_access(client)
    stream = _Stream(client, headers)
    stream.until("alert.summary")
    before = ctx.db.query("SELECT last_seen_ts FROM sessions WHERE revoked = 0")[0]["last_seen_ts"]
    for _ in range(3):
        ctx.bus.publish("device.updated", {})
        stream.until("device.updated")
    assert ctx.db.query("SELECT last_seen_ts FROM sessions WHERE revoked = 0")[0]["last_seen_ts"] == before
    stream.response.close()


def test_the_internal_event_is_not_sent(api):  # noqa: F811
    client, ctx = api
    headers = full_access(client)
    _mode(client, headers, "pro")
    recent = client.get("/api/v1/events/recent", headers=headers).get_json()["events"]
    assert all(e["payload"] == {} for e in recent if e["event"] == "session.changed")
