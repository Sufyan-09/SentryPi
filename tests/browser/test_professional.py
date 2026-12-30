"""The Professional dashboard shows what the application stores, and the same records as Home."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from sentrypi.core.models import DeviceClass, Severity


@pytest.fixture
def settings(settings, tmp_path):
    """Suricata and the DNS filter follow real files in the temporary folder."""
    return settings.model_copy(update={
        "suricata_enabled": True, "suricata_eve_log": str(tmp_path / "eve.json"),
        "suricata_rules_dir": str(tmp_path / "rules"),
        "dns_security_enabled": True, "dns_security_provider": "pihole",
        "dns_security_log_path": str(tmp_path / "pihole.log")})


@pytest.fixture
def query_log(settings):
    """SentryPi follows a query log that is there when it starts. Ask for it before ``box``."""
    Path(settings.dns_security_log_path).touch()
    return settings.dns_security_log_path


def _seed(box):
    now = box.ctx.clock.now()
    box.device(1, device_class=DeviceClass.CAMERA, hostname="Door camera", vendor="Acme")
    box.ctx.db.execute("UPDATE devices SET class_reason = 'ports 554 and 80' WHERE device_id = 'dev-1'")
    box.device(2, hostname="Old phone")
    box.alert(1, publish=False, ts=now - 60, mitre=["T0885"], severity=Severity.CRITICAL, device_id="dev-1", device_name="Door camera")
    box.alert(2, publish=False, ts=now - 7000, severity=Severity.HIGH, rule_id="SR-09", mitre=["T1046"], device_id="dev-2")
    box.alert(3, publish=False, ts=now - 3 * 86400, severity=Severity.LOW, rule_id="SR-16", mitre=[])
    box.ctx.cve_repo.add_finding("dev-1", port=80, product="webcam", version="1.0", cve_id="CVE-2024-1111",
                                 severity="high", summary="A known hole in the camera's web page.")
    box.ctx.network_events.insert_many([{
        "ts": now - 30, "kind": "conn", "uid": "C1", "src_ip": "192.168.1.11", "src_port": 40000, "dst_ip": "203.0.113.9",
        "dst_port": 443, "proto": "tcp", "service": "ssl", "device_id": "dev-1", "device_name": "Door camera",
        "summary": "TLS to 203.0.113.9", "data": {"orig_bytes": 1234}}])


def _get(t, path):
    return t.page.evaluate("(p) => fetch('/api/v1/' + p).then((r) => r.json())", path)


def _soc(t, view="alerts"):
    t.page.click(".tab[data-tab=soc]")
    t.until("soc.loaded")
    t.page.click(f"[data-soc-view={view}]")


def test_device_inventory_and_details(tab, box):
    _seed(box)
    t = tab("pro")
    t.page.click(".tab[data-tab=devices]")
    stored = _get(t, "devices")
    assert t.page.locator("#device-grid [data-device-id]").count() == len(stored) >= 2
    t.page.click("[data-device-id=dev-1]")
    t.until("document.querySelector('#drawer-live')")
    drawer = t.text("#drawer-body")
    for value in ("AA:BB:CC:00:00:01", "192.168.1.11", "Acme", "camera (ports 554 and 80)", "CVE-2024-1111",
                  "A known hole in the camera's web page.", "Critical"):
        assert value in drawer, value
    t.page.click("[data-close-drawer]")
    t.page.click("[data-device-id=dev-2]")
    t.until("document.querySelector('#drawer-title').textContent === 'Old phone'")
    assert "never checked for weaknesses" in t.text("#drawer-body"), "no finding is not a clean bill of health"
    assert "unknown" in t.text("#drawer-live")


def test_alert_evidence_rule_and_techniques(tab, box):
    _seed(box)
    t = tab("pro")
    _soc(t)
    t.page.click("#soc-rows tr[data-alert-id=al-1]")
    t.until("document.querySelector('#soc-detail').textContent.includes('raised by')")
    detail = t.text("#soc-detail")
    rule = next(r for r in _get(t, "soc/rules")["rules"] if r["rule_id"] == "SR-04")
    for value in ("Critical", "SR-04", rule["name"], *rule["mitre"], "203.0.113.9", "4444", "Door camera"):
        assert value in detail, value
    evidence = json.loads(t.text("#soc-detail pre"))
    assert evidence == {"dst_ip": "203.0.113.9", "dst_port": 4444} | {k: v for k, v in evidence.items() if k == "soc_category"}


def test_filters_and_time_windows(tab, box):
    _seed(box)
    t = tab("pro")
    _soc(t)

    def shown():
        return t.page.evaluate("[...document.querySelectorAll('#soc-rows tr[data-alert-id]')].map((r) => r.dataset.alertId).sort()")

    assert shown() == ["al-1", "al-2", "al-3"]
    for name, value, expected in (("min_severity", "high", ["al-1", "al-2"]), ("min_severity", "critical", ["al-1"])):
        t.page.select_option(f"#soc-filters [name={name}]", value)
        t.page.wait_for_timeout(500)
        assert shown() == expected
    t.page.select_option("#soc-filters [name=min_severity]", "")
    t.page.fill("#soc-filters [name=q]", "SR-16")
    t.page.wait_for_timeout(900)
    assert shown() == ["al-3"]
    for window, total in (("1h", 1), ("6h", 2), ("24h", 2), ("7d", 3)):
        t.page.select_option("#soc-window", window)
        t.until(f"soc.overview?.window === '{window}'")
        assert _get(t, f"soc/overview?window={window}")["total"] == total
        kpis = t.text("#soc-kpis").split("\n")
        assert kpis[kpis.index("All alerts") + 1] == str(total)


def test_rules_and_attack_coverage(tab, box):
    _seed(box)
    t = tab("pro")
    _soc(t, "rules")
    rules = _get(t, "soc/rules")["rules"]
    assert t.page.locator("#soc-rule-rows tr").count() == len(rules) > 20
    row = t.text("#soc-rule-rows tr:has-text('SR-09')")
    hit = next(r for r in rules if r["rule_id"] == "SR-09")
    assert (hit["hits_24h"], hit["hits_7d"]) == (1, 1)
    assert all(m in row for m in hit["mitre"])
    t.page.click("[data-soc-view=attack]")
    attack = _get(t, "soc/attack?domain=enterprise")
    assert str(attack["detected"]) in t.text("#soc-attack-summary")
    assert t.page.locator("#soc-attack-matrix button").count() == sum(len(c["techniques"]) for c in attack["matrix"])


def test_network_records(tab, box):
    _seed(box)
    t = tab("pro")
    _soc(t, "network")
    assert "1 connection" in t.text("#soc-network-counts")
    row = t.text("#soc-network-rows tr")
    assert "192.168.1.11:40000 → 203.0.113.9:443" in row
    assert "Door camera" in row


def test_engine_counters_come_from_the_records(query_log, settings, box, tab):
    """Real files, read by the real adapters: one good, one refused and two unreadable lines."""
    now = time.time()
    stamp = time.strftime("%Y-%m-%dT%H:%M:%S.000000+0000", time.gmtime(now))
    alert = {"timestamp": stamp, "event_type": "alert", "src_ip": "192.168.1.11", "src_port": 5000, "dest_ip": "203.0.113.9",
             "dest_port": 80, "proto": "TCP",
             "alert": {"signature_id": 1, "gid": 1, "rev": 1, "signature": "Test", "severity": 2, "category": "Misc"}}
    refused = {k: v for k, v in alert.items() if k != "src_ip"}
    with open(settings.suricata_eve_log, "w") as log:
        log.write("\n".join([json.dumps(alert), json.dumps(refused), "{broken", ""]))
    with open(query_log, "a") as log:
        log.write("not a query log line\n")
    box.ctx.tick()
    suricata, dns = box.ctx.suricata.status(), box.ctx.dns_security.status()
    assert (suricata.rejected, dns.malformed_lines) == (1, 1)

    t = tab("pro")
    t.page.click(".tab[data-tab=system]")
    t.page.wait_for_selector("[data-service=suricata]")
    row, dns_row = t.text("[data-service=suricata]"), t.text("[data-service=dns]")
    assert "Incomplete alerts refused: 1" in row
    assert f"Unreadable lines: {suricata.malformed_lines}" in row
    assert "Unreadable lines: 1" in dns_row
    for engine in ("suricata", "dns"):
        assert t.page.get_attribute(f"[data-service={engine}]", "data-state") not in ("operational", "simulated")
    assert t.page.get_attribute("[data-service=zeek]", "data-state") == "disabled"
    _soc(t, "trends")
    assert "Incomplete alerts refused: 1" in t.text("[data-sensor=suricata]")
    kpis = t.text("#soc-kpis") if t.page.is_visible("#soc-kpis") else t.page.text_content("#soc-kpis")
    sensors = _get(t, "soc/overview?window=1h")["sensors"]
    working = sum(s["service_state"] in ("operational", "simulated") for s in sensors)
    assert f"{working}/{len(sensors)}" in kpis
    assert working < len(sensors)

    t.choose("layman")
    t.until("state.mode === 'layman'")
    t.page.click(".tab[data-tab=system]")
    t.page.wait_for_selector("[data-service=suricata]")
    home = t.text("#services-list")
    assert "Attack detection" in home
    assert "refused" not in home
    assert t.page.get_attribute("[data-service=suricata]", "data-state") not in ("operational", "simulated")


def test_an_enabled_engine_without_its_log_is_not_working(tab, box):
    t = tab("pro")
    t.until("document.querySelector('#service-note').hidden === false", timeout=30000)
    assert "Suricata" in t.text("#service-note")
    t.page.click(".tab[data-tab=system]")
    t.page.wait_for_selector("[data-service=suricata]")
    assert t.page.get_attribute("[data-service=suricata]", "data-state") == "unavailable"
    assert "not working" in t.text("[data-service=suricata]")
    assert "no query log" in t.text("[data-service=dns]"), "switched on without its log is not the same as off"


@pytest.mark.parametrize("mode", ["layman", "pro"])
def test_learning_that_is_switched_off_is_shown_as_off(tab, mode):
    t = tab(mode)
    t.page.click(".tab[data-tab=system]")
    t.page.wait_for_selector("[data-service=anomaly]")
    assert t.page.get_attribute("[data-service=anomaly]", "data-state") == "disabled"
    assert "still learning" not in t.text("[data-service=anomaly]").lower()
    assert t.page.get_attribute("[data-service=rules]", "data-state") != "disabled"


def test_remediation_status_and_audit_history(tab, box):
    _seed(box)
    t = tab("pro")
    _soc(t)
    t.page.click("#soc-rows tr[data-alert-id=al-1]")
    t.page.click("#soc-detail >> text=Block 203.0.113.9")
    t.page.wait_for_selector("#modal:not([hidden])")
    t.page.click("#modal-confirm")
    t.until("document.querySelector('#toasts').textContent.includes('Applied')")
    t.page.click(".tab[data-tab=audit]")
    t.until("document.querySelector('#audit-rows').textContent.includes('203.0.113.9')")
    stored = _get(t, "remediation/history?limit=100")
    assert t.page.locator("#audit-rows tr").count() == len(stored)
    assert "block_ip" in t.text("#audit-rows")
    assert "executed" in t.text("#audit-rows")
    assert "chain verified" in t.text("#audit-integrity")


def test_both_dashboards_show_the_same_records(tab, box):
    _seed(box)
    t = tab("pro")
    t.until("state.known.has('devices') && state.known.has('alerts') && state.counts")
    ids = "[state.alerts.map((a) => a.alert_id).sort(), state.devices.map((d) => d.device_id).sort(), state.counts.last_24h]"
    pro, counts = t.page.evaluate(ids), t.text("#severity-counts")
    assert "also those already closed" in t.text("[data-panel=overview]")
    t.choose("layman")
    t.until("state.mode === 'layman' && state.known.has('devices') && state.known.has('alerts')")
    assert t.page.evaluate(ids) == pro
    assert t.text("#severity-counts") == counts
    # The Professional view counts another window, and says which.
    t.choose("pro")
    t.until("state.mode === 'pro'")
    _soc(t)
    assert "last hour" in t.text("#soc-kpis")
