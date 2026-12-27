"""Simulated Suricata feed: recorded real alerts, replayed on mock hardware into the SOC."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

from sentrypi.services.soc.catalog import parse_signature_rules
from sentrypi.services.suricata.adapter import SuricataAdapter
from sentrypi.sim.ids_replay import RECORDED_HOME, SimulatedIdsFeed, load_recorded

ROOT = Path(__file__).resolve().parents[2]
RECORDED = ROOT / "config" / "suricata" / "sim" / "recorded_eve.jsonl"
RULES = ROOT / "config" / "suricata" / "rules" / "sentrypi.rules"


def test_recording_matches_the_shipped_rules():
    """Re-run scripts/record_suricata_alerts.py when this fails after a rule change."""
    records = {r["alert"]["signature_id"]: r for r in load_recorded(RECORDED)}
    rules = {r.sid: r for r in parse_signature_rules(RULES)}
    assert set(records) == set(rules), "every rule needs one recorded alert, and only rules"
    for sid, rule in rules.items():
        rec = records[sid]
        assert rec["event_type"] == "alert"
        assert rec["alert"]["signature"] == rule.msg, sid
        assert rec["alert"]["rev"] == rule.rev, sid
        assert rec["alert"]["severity"] == rule.priority, sid
        assert rec["in_iface"] == "recorded"


class _Devices:
    def __init__(self, ips):
        self._devices = [SimpleNamespace(ip=ip, device_id=f"dev-{i}") for i, ip in enumerate(ips)]

    def list(self, limit=500):
        return self._devices[:limit]


def test_feed_writes_due_alerts_with_sim_time_and_known_devices(tmp_path: Path):
    out = tmp_path / "eve.json"
    feed = SimulatedIdsFeed(RECORDED, out, _Devices(["192.168.50.10", "192.168.50.11"]),
                            seed=1, mean_interval_s=60, first_after_s=30)
    start = 1_800_000_000.0
    assert feed.tick(start) == 0  # schedules the first attack
    assert feed.tick(start + 29) == 0
    written = feed.tick(start + 3600)
    assert written >= 20
    lines = [json.loads(x) for x in out.read_text().splitlines()]
    assert len(lines) == written == feed.written
    assert len({line["flow_id"] for line in lines}) == len(lines), "each replay is its own event"
    for line in lines:
        assert line["timestamp"].startswith("2027-01-15T")  # 1_800_000_000 is 2027-01-15
        assert line["in_iface"] == "simulated"
        addrs = {line["src_ip"], line["dest_ip"]}
        assert not addrs & set(RECORDED_HOME), "recorded home addresses are replaced"
        assert addrs & {"192.168.50.10", "192.168.50.11"} or "192.168.1.1" in addrs
        if "flow" in line:
            assert line["flow"]["src_ip"] == line["src_ip"] or line["flow"]["src_ip"] == line["dest_ip"]


def test_feed_rotates_and_keeps_addresses_without_devices(tmp_path: Path):
    out = tmp_path / "eve.json"
    feed = SimulatedIdsFeed(RECORDED, out, None, seed=2, mean_interval_s=10, first_after_s=0,
                            max_bytes=3000)
    for t in (0.0, 500.0, 1000.0):
        feed.tick(t)
    assert (tmp_path / "eve.json.1").exists()
    assert any({json.loads(x)["src_ip"], json.loads(x)["dest_ip"]} & set(RECORDED_HOME)
               for x in out.read_text().splitlines())


def test_replayed_records_parse_like_real_suricata(tmp_path: Path, application):
    out = tmp_path / "eve.json"
    feed = SimulatedIdsFeed(RECORDED, out, None, seed=3, mean_interval_s=30, first_after_s=0)
    settings = SimpleNamespace(suricata_enabled=True, suricata_eve_log=str(out))
    adapter = SuricataAdapter(settings, pipeline=application.pipeline)
    adapter.start()
    feed.tick(1_800_000_000.0)
    feed.tick(1_800_003_600.0)
    stored = adapter.poll(now=1_800_003_600.0)
    assert stored > 0
    alerts = [a for a in application.alerts.list(limit=500) if a.source == "suricata"]
    assert len(alerts) == stored
    for alert in alerts:
        assert alert.rule_id.startswith("1:10000")
        assert alert.title.startswith("SENTRYPI ")
        assert 1_800_000_000.0 <= alert.ts <= 1_800_003_601.0
        assert alert.mitre and alert.evidence["soc_category"]


def test_application_replays_into_the_soc(settings):
    from sentrypi.clock import FrozenClock
    from sentrypi.context import Application
    from sentrypi.sim.scenarios import load_scenario

    app = Application(settings.model_copy(update={"sim_ids": True}),
                      clock=FrozenClock(start=1_700_000_000.0),
                      scenario=load_scenario("quiet_home"), notify=False)
    app.start()
    try:
        assert app.suricata.enabled and app.sim_ids is not None
        assert not app.snort.enabled
        for step in range(0, 4 * 3600, 60):
            app.clock._frozen = 1_700_000_000.0 + step  # noqa: SLF001 - tests own the clock
            app.tick(app.clock.now())
        ids_alerts = [a for a in app.alerts.list(limit=500) if a.source == "suricata"]
        assert ids_alerts, "the replay reached the alert table"
        assert all(a.evidence.get("soc_category") for a in ids_alerts)
        assert all(a.mitre for a in ids_alerts)
        assert any(a.device_id for a in ids_alerts), "alerts land on known devices"
    finally:
        app.stop()


def test_simulated_feed_refused_off_mock_hardware(settings):
    from sentrypi.context import Application

    with pytest.raises(ValueError, match="HAL=mock"):
        Application(settings.model_copy(update={"sim_ids": True, "hal": "lab"}), notify=False)


ZEEK_RECORDED = ROOT / "config" / "zeek" / "sim" / "recorded_zeek.jsonl"


def test_zeek_recording_covers_every_rule_and_normal_traffic():
    """Re-run scripts/record_zeek_traffic.py when this fails after a capture change."""
    cases = {e["case"] for e in load_recorded(ZEEK_RECORDED)}
    rules = {r.sid for r in parse_signature_rules(RULES)}
    assert cases == rules | {"normal"}


def test_feed_replays_zeek_logs_beside_each_attack(tmp_path: Path):
    from sentrypi.services.zeek.adapter import ZeekAdapter
    from sentrypi.storage.db import Database
    from sentrypi.storage.repos import NetworkEventRepo

    zeek_dir = tmp_path / "zeek"
    homes = ["192.168.50.10", "192.168.50.11"]
    feed = SimulatedIdsFeed(RECORDED, tmp_path / "eve.json", _Devices(homes), seed=3,
                            mean_interval_s=120, first_after_s=10,
                            zeek_recorded=ZEEK_RECORDED, zeek_dir=zeek_dir)
    db = Database(tmp_path / "s.db")
    db.migrate()
    repo = NetworkEventRepo(db)
    settings = SimpleNamespace(zeek_enabled=True, zeek_log_dir=str(zeek_dir), zeek_poll_interval_s=5.0,
                               zeek_log_files=["notice.log", "conn.log", "dns.log", "http.log", "ssl.log"])
    zeek = ZeekAdapter(settings, network=repo)
    assert zeek.start() is True
    start = 1_800_000_000.0
    feed.tick(start)
    feed.tick(start + 1800)
    zeek.poll(now=start + 1800)
    assert feed.zeek_written > 0 and zeek.status().network_events == feed.zeek_written
    assert zeek.status().errors == 0
    events = repo.search(limit=5000)
    assert all(start <= e["ts"] <= start + 1900 for e in events)
    assert not {e["src_ip"] for e in events} & set(RECORDED_HOME)
    # Ordinary traffic every two minutes, so the activity view is never empty.
    assert repo.counts_since(0).get("dns", 0) >= 15
    # Each Suricata alert has Zeek records on its addresses within seconds.
    for line in (tmp_path / "eve.json").read_text().splitlines():
        alert = json.loads(line)
        ts = datetime.strptime(alert["timestamp"], "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()
        near = repo.search(ips=[alert["src_ip"], alert["dest_ip"]], since=ts - 60, before=ts + 60)
        assert near, alert["alert"]["signature"]
