"""Simulated Snort feed: recorded real alerts, replayed on mock hardware into the SOC."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from sentrypi.services.snort.adapter import SnortAdapter
from sentrypi.services.soc.catalog import parse_snort_rules
from sentrypi.sim.ids_replay import RECORDED_HOME, SimulatedSnortFeed, load_recorded

ROOT = Path(__file__).resolve().parents[2]
RECORDED = ROOT / "config" / "snort" / "sim" / "recorded_alerts.jsonl"
RULES = ROOT / "config" / "snort" / "rules" / "sentrypi.rules"


def test_recording_matches_the_shipped_rules():
    """Re-run scripts/record_snort_alerts.py when this fails after a rule change."""
    records = {r["sid"]: r for r in load_recorded(RECORDED)}
    rules = {r.sid: r for r in parse_snort_rules(RULES)}
    assert set(records) == set(rules), "every rule needs one recorded alert, and only rules"
    for sid, rule in rules.items():
        rec = records[sid]
        assert rec["msg"] == rule.msg, sid
        assert rec["rev"] == rule.rev, sid
        assert rec["priority"] == rule.priority, sid
        assert rec["rule"] == f"1:{sid}:{rule.rev}"
        assert rec["iface"] == "recorded"


class _Devices:
    def __init__(self, ips):
        self._devices = [SimpleNamespace(ip=ip, device_id=f"dev-{i}") for i, ip in enumerate(ips)]

    def list(self, limit=500):
        return self._devices[:limit]


def test_feed_writes_due_alerts_with_sim_time_and_known_devices(tmp_path: Path):
    out = tmp_path / "alert_json.txt"
    feed = SimulatedSnortFeed(RECORDED, out, _Devices(["192.168.50.10", "192.168.50.11"]),
                              seed=1, mean_interval_s=60, first_after_s=30)
    start = 1_800_000_000.0
    assert feed.tick(start) == 0  # schedules the first attack
    assert feed.tick(start + 29) == 0
    written = feed.tick(start + 3600)
    assert written >= 20
    lines = [json.loads(x) for x in out.read_text().splitlines()]
    assert len(lines) == written == feed.written
    for line in lines:
        assert start + 30 <= line["seconds"] <= start + 3600
        assert line["iface"] == "simulated"
        addrs = {line["src_addr"], line["dst_addr"]}
        assert not addrs & set(RECORDED_HOME), "recorded home addresses are replaced"
        assert addrs & {"192.168.50.10", "192.168.50.11"} or "192.168.1.1" in addrs
        assert line["src_ap"].startswith(line["src_addr"] + ":")


def test_feed_is_quiet_until_due_and_rotates(tmp_path: Path):
    out = tmp_path / "alert_json.txt"
    feed = SimulatedSnortFeed(RECORDED, out, None, seed=2, mean_interval_s=10, first_after_s=0,
                              max_bytes=2000)
    feed.tick(0.0)
    feed.tick(500.0)
    feed.tick(1000.0)
    assert (tmp_path / "alert_json.txt.1").exists()
    # Without devices the recorded addresses stay as recorded.
    assert any(json.loads(x)["src_addr"] in RECORDED_HOME or json.loads(x)["dst_addr"] in RECORDED_HOME
               for x in out.read_text().splitlines())


def test_replayed_lines_parse_like_real_snort(tmp_path: Path):
    out = tmp_path / "alert_json.txt"
    feed = SimulatedSnortFeed(RECORDED, out, None, seed=3, mean_interval_s=30, first_after_s=0)
    settings = SimpleNamespace(
        snort_enabled=True, snort_alert_log=str(out), snort_binary="", snort_config="",
        snort_interface=None,
    )
    submitted = []
    pipeline = SimpleNamespace(submit=lambda det, now=None: submitted.append(det) or det)
    adapter = SnortAdapter(settings, pipeline=pipeline)
    adapter.start()
    feed.tick(1_800_000_000.0)
    feed.tick(1_800_003_600.0)
    assert adapter.poll(now=1_800_003_600.0) == feed.written > 0
    for det in submitted:
        assert det.alert.rule_id.startswith("1:10000")
        assert det.alert.title.startswith("SENTRYPI ")
        assert 1_800_000_000.0 <= det.alert.ts <= 1_800_003_600.0


def test_application_replays_into_the_soc(settings):
    from sentrypi.clock import FrozenClock
    from sentrypi.context import Application
    from sentrypi.sim.scenarios import load_scenario

    app = Application(settings.model_copy(update={"sim_ids": True}),
                      clock=FrozenClock(start=1_700_000_000.0),
                      scenario=load_scenario("quiet_home"), notify=False)
    app.start()
    try:
        assert app.snort.enabled and app.sim_ids is not None
        for step in range(0, 4 * 3600, 60):
            app.clock._frozen = 1_700_000_000.0 + step  # noqa: SLF001 - tests own the clock
            app.tick(app.clock.now())
        snort_alerts = [a for a in app.alerts.list(limit=500) if a.source == "snort"]
        assert snort_alerts, "the replay reached the alert table"
        assert all(a.evidence.get("soc_category") for a in snort_alerts)
        assert all(a.mitre for a in snort_alerts)
        assert any(a.device_id for a in snort_alerts), "alerts land on known devices"
    finally:
        app.stop()


def test_simulated_feed_refused_off_mock_hardware(settings):
    from sentrypi.context import Application

    with pytest.raises(ValueError, match="HAL=mock"):
        Application(settings.model_copy(update={"sim_ids": True, "hal": "lab"}), notify=False)
