"""SOC sensor health: is Snort running, are its rules SentryPi's, community rule count."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from sentrypi.hal.mock.drivers import Faults, MockHealth
from sentrypi.hal.real.drivers import PiHealth
from sentrypi.services.soc.sensors import count_rules, rules_sync_state, snort_sensor


def test_pi_health_finds_processes(tmp_path: Path):
    proc = tmp_path / "proc"
    for pid, name in ((100, "bash"), (101, "snort")):
        (proc / str(pid)).mkdir(parents=True)
        (proc / str(pid) / "comm").write_text(name + "\n")
    (proc / "self").mkdir()
    health = PiHealth({}, data_dir=str(tmp_path))
    assert health.process_running("snort", proc) is True
    assert health.process_running("zeek", proc) is False
    assert health.process_running("snort", tmp_path / "missing") is None


def test_mock_health_process_is_unknown_unless_scripted():
    assert MockHealth().process_running("snort") is None
    assert MockHealth(Faults(["process:snort=false"])).process_running("snort") is False
    assert MockHealth(Faults(["process:snort"])).process_running("snort") is True


def test_rules_sync_and_count(tmp_path: Path):
    shipped = tmp_path / "shipped.rules"
    shipped.write_text("alert tcp any any -> any 23 (sid:1;)\n")
    installed = tmp_path / "installed.rules"
    assert rules_sync_state(shipped, installed) == "missing"
    installed.write_text(shipped.read_text())
    assert rules_sync_state(shipped, installed) == "current"
    installed.write_text("# alert disabled\nalert tcp any any -> any 22 (sid:2;)\ndrop ip any any -> any any (sid:3;)\n")
    assert rules_sync_state(shipped, installed) == "outdated"
    assert count_rules(installed) == 2
    assert count_rules(tmp_path / "none.rules") is None


def _status(**kw):
    base = dict(enabled=True, alert_log_present=True, alert_log="/var/log/snort/alert_json.txt",
                last_alert_ts=None)
    base.update(kw)
    return SimpleNamespace(**base)


def _setup(tmp_path: Path, *, same: bool = True, community: int = 0):
    shipped = tmp_path / "sentrypi.rules"
    shipped.write_text("alert tcp any any -> any 23 (sid:1000001;)\n")
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    (rules_dir / "sentrypi.rules").write_text(shipped.read_text() if same else "changed\n")
    if community:
        c = rules_dir / "snort3-community-rules"
        c.mkdir()
        (c / "snort3-community.rules").write_text("alert tcp any any -> any any (sid:9;)\n" * community)
    return SimpleNamespace(snort_rules_dir=str(rules_dir)), shipped


def test_sensor_ok_with_community_rules(tmp_path: Path):
    settings, shipped = _setup(tmp_path, community=3)
    row = snort_sensor(settings, _status(), shipped, 23, running=True)
    assert row["state"] == "ok"
    assert row["detail"] == "23 SentryPi signatures + 3 community rules"
    assert row["rules_sync"] == "current" and row["running"] is True


def test_sensor_critical_when_snort_is_not_running(tmp_path: Path):
    settings, shipped = _setup(tmp_path)
    row = snort_sensor(settings, _status(), shipped, 23, running=False)
    assert row["state"] == "crit"
    assert "not running" in row["detail"]


def test_sensor_warns_on_outdated_rules_and_missing_log(tmp_path: Path):
    settings, shipped = _setup(tmp_path, same=False)
    row = snort_sensor(settings, _status(alert_log_present=False), shipped, 23, running=True)
    assert row["state"] == "warn"
    assert "setup-snort.sh" in row["detail"] and "no alert log" in row["detail"]


def test_sensor_off_and_simulated(tmp_path: Path):
    settings, shipped = _setup(tmp_path)
    assert snort_sensor(settings, _status(enabled=False), shipped, 23)["state"] == "off"
    unknown = snort_sensor(settings, _status(), shipped, 23, running=None)
    assert unknown["state"] == "ok" and "process not visible" in unknown["detail"]
    row = snort_sensor(settings, _status(), shipped, 23, simulated=True)
    assert row["simulated"] is True and row["state"] == "ok"
    assert row["detail"].startswith("simulated")


def test_zeek_sensor_states():
    from types import SimpleNamespace

    from sentrypi.services.soc.sensors import zeek_sensor

    def status(**kw):
        return SimpleNamespace(**{"enabled": True, "errors": 0, "last_error": "", "log_dir": "/z", **kw})

    off = zeek_sensor(status(enabled=False), events_5m=0, last_event_ts=None, now=1000.0)
    assert off["state"] == "off" and "setup-zeek.sh" in off["detail"]
    ok = zeek_sensor(status(), events_5m=1234, last_event_ts=990.0, now=1000.0, running=True)
    assert ok["state"] == "ok" and ok["detail"] == "1,234 network events in the last 5 minutes"
    stale = zeek_sensor(status(), events_5m=0, last_event_ts=None, now=1000.0, running=True)
    assert stale["state"] == "warn" and "is Zeek capturing" in stale["detail"]
    dead = zeek_sensor(status(), events_5m=0, last_event_ts=990.0, now=1000.0, running=False)
    assert dead["state"] == "crit"
    sim = zeek_sensor(status(), events_5m=5, last_event_ts=None, now=1000.0, simulated=True)
    assert sim["state"] == "ok" and sim["detail"].startswith("simulated")
