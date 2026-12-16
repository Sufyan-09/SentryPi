"""M34 — integration tests for Snort 3 alert ingestion.

These tests drive the real :class:`~sentrypi.services.alerts.pipeline.AlertPipeline`
and SQLite storage, feeding Snort-format JSON alerts through the adapter. No Snort
binary and no network are required.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]  # repo root
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sentrypi.clock import FrozenClock  # noqa: E402
from sentrypi.context import Application  # noqa: E402
from sentrypi.settings import Settings  # noqa: E402
from sentrypi.sim.scenarios import load_scenario  # noqa: E402

NOW = 1_700_000_000.0


def _make_alert_json(alerts):
    """Render a list of alert dicts as Snort alert_json lines (one per line)."""
    return "\n".join(json.dumps(a) for a in alerts) + "\n"


# Snort alert_json fixtures (mirror Snort's real output fields).
SAMPLE_ALERTS = [
    {
        "timestamp": "11/14-22:13:20.123456",
        "pkt_num": 1,
        "proto": "TCP",
        "pkt_gen": "stream_tcp",
        "pkt_len": 97,
        "dir": "C2S",
        "src_ap": "198.51.100.10:44444",
        "dst_ap": "192.168.50.20:23",
        "rule": "1:1000001:1",
        "action": "allowed",
        "msg": "TELNET access attempt",
        "class": "attempted-recon",
        "priority": 3,
        "gid": 1,
        "sid": 1000001,
        "rev": 1,
    },
    {
        "timestamp": "11/14-22:13:21.654321",
        "pkt_num": 2,
        "proto": "TCP",
        "pkt_gen": "stream_tcp",
        "pkt_len": 150,
        "dir": "C2S",
        "src_ap": "203.0.113.5:12345",
        "dst_ap": "192.168.50.30:445",
        "rule": "1:1000002:1",
        "action": "would_drop",
        "msg": "SMB access attempt",
        "class": "attempted-admin",
        "priority": 1,
        "gid": 1,
        "sid": 1000002,
        "rev": 1,
    },
    {
        # Malformed entry that must be skipped (missing rule + msg).
        "timestamp": "11/14-22:13:22.000000",
        "proto": "UDP",
        "src_ap": "192.168.50.1:53",
        "dst_ap": "198.51.100.20:53",
    },
    {
        "timestamp": "11/14-22:13:23.000000",
        "proto": "TCP",
        "src_ap": "198.51.100.10:44444",
        "dst_ap": "192.168.50.20:23",
        "rule": "1:1000001:1",
        "action": "allowed",
        "msg": "TELNET access attempt",
        "class": "attempted-recon",
        "priority": 3,
        "gid": 1,
        "sid": 1000001,
        "rev": 1,
    },
]


def _write_alerts(log_path: Path, alerts):
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text(_make_alert_json(alerts), encoding="utf-8")


def test_snort_ingest_stores_alerts(tmp_path):
    """Snort JSON alerts flow through the pipeline into SQLite."""
    settings = Settings(
        data_dir=tmp_path,
        db_path=tmp_path / "sentrypi.db",
        env="dev",
        hal="mock",
        cache_backend="memory",
        llm_mode="template",
        config_dir=ROOT / "config",
        secret_key="test-secret-key-that-is-long-enough-for-hs256",
        snort_enabled=True,
        snort_binary="snort",
        snort_config="/usr/local/etc/snort/snort.lua",
        snort_alert_log=str(tmp_path / "snort" / "alert_json.txt"),
    )
    clock = FrozenClock(start=NOW)
    app = Application(
        settings, clock=clock, scenario=load_scenario("quiet_home"), notify=False
    )
    app.start()

    # Simulate Snort having started (without actually running the binary).
    app.snort._running = True

    # Write Snort alerts to the log file and poll.
    log_path = Path(settings.snort_alert_log)
    _write_alerts(log_path, SAMPLE_ALERTS)
    submitted = app.snort.poll(now=NOW)

    # Three well-formed alerts (TELNET appears twice), one malformed (skipped).
    # Pipeline dedups the repeated TELNET, so 2 stored.
    assert submitted == 2
    stats = app.snort.status()
    assert stats.received == 4
    assert stats.normalized == 3
    assert stats.submitted == 2
    assert stats.skipped == 2  # 1 malformed + 1 pipeline dedup

    alerts = app.alerts.list(limit=1000)
    snort_alerts = [a for a in alerts if a.source == "snort"]
    assert len(snort_alerts) == 2

    telnet = next(a for a in snort_alerts if a.rule_id == "1:1000001")
    assert telnet.severity.value == "medium"  # priority 3
    assert telnet.device_id is None  # no device matches 198.51.100.10 or 192.168.50.20
    assert telnet.evidence["sid"] == 1000001
    assert telnet.evidence["src_ip"] == "198.51.100.10"
    assert telnet.evidence["dst_port"] == 23

    smb = next(a for a in snort_alerts if a.rule_id == "1:1000002")
    assert smb.severity.value == "critical"  # priority 1
    assert smb.evidence["action"] == "would_drop"

    app.stop()


def test_snort_dedup_via_pipeline(tmp_path):
    """Repeated Snort alerts are deduplicated by the pipeline."""
    settings = Settings(
        data_dir=tmp_path,
        db_path=tmp_path / "sentrypi.db",
        env="dev",
        hal="mock",
        cache_backend="memory",
        llm_mode="template",
        config_dir=ROOT / "config",
        secret_key="test-secret-key-that-is-long-enough-for-hs256",
        snort_enabled=True,
        snort_binary="snort",
        snort_config="/usr/local/etc/snort/snort.lua",
        snort_alert_log=str(tmp_path / "snort" / "alert_json.txt"),
    )
    clock = FrozenClock(start=NOW)
    app = Application(
        settings, clock=clock, scenario=load_scenario("quiet_home"), notify=False
    )
    app.start()
    app.snort._running = True

    log_path = Path(settings.snort_alert_log)
    single = [SAMPLE_ALERTS[0]]

    # First poll: stores the alert.
    _write_alerts(log_path, single)
    assert app.snort.poll(now=NOW) == 1

    # Second poll with same alert: deduplicated by pipeline (same dedup_key within cooldown).
    # Cooldown is 900s; advance the clock by less than that.
    clock._frozen = NOW + 60
    assert app.snort.poll(now=clock.now()) == 0

    app.stop()


def test_snort_disabled_is_noop(tmp_path):
    """When Snort is disabled, poll submits nothing and status reflects it."""
    settings = Settings(
        data_dir=tmp_path,
        db_path=tmp_path / "sentrypi.db",
        env="dev",
        hal="mock",
        cache_backend="memory",
        llm_mode="template",
        config_dir=ROOT / "config",
        secret_key="test-secret-key-that-is-long-enough-for-hs256",
        snort_enabled=False,
        snort_binary="snort",
        snort_config="/usr/local/etc/snort/snort.lua",
        snort_alert_log=str(tmp_path / "snort" / "alert_json.txt"),
    )
    clock = FrozenClock(start=NOW)
    app = Application(
        settings, clock=clock, scenario=load_scenario("quiet_home"), notify=False
    )
    app.start()

    assert app.snort.enabled is False
    assert app.snort.status().enabled is False
    assert app.snort.poll(now=NOW) == 0

    app.stop()


def test_snort_without_binary_or_log_is_harmless(tmp_path, monkeypatch):
    """No Snort binary on this host and no alert log yet: the app starts and reads nothing."""
    monkeypatch.setattr("shutil.which", lambda name: None)
    settings = Settings(
        data_dir=tmp_path,
        db_path=tmp_path / "sentrypi.db",
        env="dev",
        hal="mock",
        cache_backend="memory",
        llm_mode="template",
        config_dir=ROOT / "config",
        secret_key="test-secret-key-that-is-long-enough-for-hs256",
        snort_enabled=True,
        snort_binary="/nonexistent/snort",
        snort_config="/usr/local/etc/snort/snort.lua",
        snort_alert_log=str(tmp_path / "snort" / "alert_json.txt"),
    )
    clock = FrozenClock(start=NOW)
    app = Application(
        settings, clock=clock, scenario=load_scenario("quiet_home"), notify=False
    )
    app.start()

    # SentryPi only reads Snort's log, so a missing binary does not disable ingestion;
    # a log that does not exist yet just yields nothing until Snort creates it.
    assert app.snort.enabled is True
    assert app.snort.poll(now=NOW) == 0
    assert app.snort.status().alert_log_present is False

    app.stop()


def test_alerts_written_while_sentrypi_is_stopped_are_ingested_once(tmp_path):
    """A restart resumes Snort's log where it stopped: no gap, no replay."""
    settings = Settings(
        data_dir=tmp_path,
        db_path=tmp_path / "sentrypi.db",
        env="dev",
        hal="mock",
        cache_backend="memory",
        llm_mode="template",
        config_dir=ROOT / "config",
        secret_key="test-secret-key-that-is-long-enough-for-hs256",
        snort_enabled=True,
        snort_alert_log=str(tmp_path / "snort" / "alert_json.txt"),
    )
    log_path = Path(settings.snort_alert_log)
    _write_alerts(log_path, [])

    def run_once(alerts):
        app = Application(settings, clock=FrozenClock(start=NOW), notify=False)
        app.start()
        try:
            if alerts:
                with log_path.open("a", encoding="utf-8") as fh:
                    fh.write(_make_alert_json(alerts))
            app.snort.poll(now=NOW)
            return {a.rule_id for a in app.alerts.list(limit=50) if a.source == "snort"}
        finally:
            app.stop()

    first, second = SAMPLE_ALERTS[0], SAMPLE_ALERTS[1]
    assert run_once([first]) == {"1:1000001"}
    # Snort writes an alert while SentryPi is stopped.
    with log_path.open("a", encoding="utf-8") as fh:
        fh.write(_make_alert_json([second]))
    stored = run_once([])
    assert stored == {"1:1000001", f"{second['gid']}:{second['sid']}"}
    app = Application(settings, clock=FrozenClock(start=NOW), notify=False)
    app.start()
    try:
        assert app.snort.poll(now=NOW) == 0  # nothing replayed on the next restart
    finally:
        app.stop()
