"""M34 — unit tests for the Snort 3 alert adapter.

These tests use no Snort binary and no network. They verify parsing,
normalization, defensive handling of malformed input, and graceful
degradation when Snort is unavailable.
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]  # repo root
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sentrypi.core.models import Detection, Severity  # noqa: E402
from sentrypi.services.snort.adapter import SnortAdapter, SnortStatus  # noqa: E402


class FakeSettings:
    """Minimal settings stand-in for adapter tests."""

    def __init__(self, tmp_path, enabled=True):
        self.snort_enabled = enabled
        self.snort_binary = "snort"
        self.snort_config = "/usr/local/etc/snort/snort.lua"
        self.snort_rules_dir = "/etc/snort/rules"
        self.snort_alert_log = str(tmp_path / "snort" / "alert_json.txt")
        self.snort_interface = None
        self.snort_daq = "afpacket"
        self.snort_daq_dir = None
        self.snort_cpu_quota = "50%"
        self.snort_memory_max = "512M"


class FakePipeline:
    """Captures submitted detections for assertion."""

    def __init__(self):
        self.submitted: list = []

    def submit(self, detection, *, now=None):
        self.submitted.append(detection)
        return detection  # not deduplicated


# ------------------------------------------------------------------ settings


@pytest.fixture
def settings(tmp_path):
    return FakeSettings(tmp_path, enabled=True)


@pytest.fixture
def disabled_settings(tmp_path):
    return FakeSettings(tmp_path, enabled=False)


# ------------------------------------------------------------------ enabled/disabled


def test_adapter_disabled_when_flag_off(disabled_settings, tmp_path):
    adapter = SnortAdapter(disabled_settings)
    assert adapter.enabled is False
    assert adapter.start() is False
    assert adapter.status().enabled is False


def test_enabled_without_snort_binary_on_this_host(settings):
    """Regression: SentryPi only reads the log, so Snort's binary need not be visible."""
    settings.snort_binary = "/nonexistent/snort"
    adapter = SnortAdapter(settings)
    assert adapter.enabled is True
    assert adapter.start() is True


# ------------------------------------------------------------------ rule parsing


@pytest.mark.parametrize(
    "rule,expected",
    [
        ("1:1000000:0", (1, 1000000, 0)),
        ("1:2001219:20", (1, 2001219, 20)),
        ("1000001", (None, 1000001, None)),
        ("", (None, None, None)),
        (None, (None, None, None)),
        ("garbage:not:int:1", (None, None, 1)),
    ],
)
def test_parse_rule(settings, rule, expected):
    adapter = SnortAdapter(settings)
    assert adapter._parse_rule(rule) == expected


# ------------------------------------------------------------------ timestamp parsing


@pytest.mark.parametrize(
    "value",
    [
        "",
        None,
        "not-a-timestamp",
        "07/16-25:00:00.000000",  # invalid hour
    ],
)
def test_parse_timestamp_invalid(settings, value):
    adapter = SnortAdapter(settings)
    assert adapter._parse_timestamp(value) is None


def test_parse_timestamp_snort3_default_layout(settings):
    """Snort 3 writes MM/DD-HH:MM:SS.uuuuuu in local time, without a year."""
    from datetime import datetime

    adapter = SnortAdapter(settings)
    now = datetime(2026, 12, 15, 21, 0, 0)
    ts = adapter._parse_timestamp("12/15-20:00:01.250000", now=now)
    assert ts == datetime(2026, 12, 15, 20, 0, 1, 250000).timestamp()
    # Read just after New Year: December belongs to the previous year.
    ts = adapter._parse_timestamp("12/31-23:59:59.000000", now=datetime(2027, 1, 1, 0, 5))
    assert ts == datetime(2026, 12, 31, 23, 59, 59).timestamp()


def test_parse_timestamp_with_show_year(settings):
    from datetime import datetime

    adapter = SnortAdapter(settings)
    ts = adapter._parse_timestamp("26/12/15-20:00:01.500000")
    assert ts == datetime(2026, 12, 15, 20, 0, 1, 500000).timestamp()


def test_seconds_field_wins_and_keeps_microseconds(settings):
    adapter = SnortAdapter(settings)
    raw = {"seconds": 1765828801, "timestamp": "12/15-20:00:01.250000", "rule": "1:1:1"}
    assert adapter._event_time(raw) == 1765828801.25


# ------------------------------------------------------------------ severity mapping


def test_severity_from_priority(settings):
    adapter = SnortAdapter(settings)
    assert adapter._severity_from_snort(1, None, None) is Severity.CRITICAL
    assert adapter._severity_from_snort(2, None, None) is Severity.HIGH
    assert adapter._severity_from_snort(3, None, None) is Severity.MEDIUM
    assert adapter._severity_from_snort(4, None, None) is Severity.LOW


def test_severity_from_action_fallback(settings):
    adapter = SnortAdapter(settings)
    assert adapter._severity_from_snort(None, None, "would_drop") is Severity.HIGH
    assert adapter._severity_from_snort(None, None, "allowed") is Severity.MEDIUM


# ------------------------------------------------------------------ AP splitting


def test_split_ap(settings):
    adapter = SnortAdapter(settings)
    assert adapter._split_ap("192.168.1.2:50284") == ("192.168.1.2", 50284)
    assert adapter._split_ap("10.0.0.1") == ("10.0.0.1", None)
    assert adapter._split_ap("") == (None, None)
    assert adapter._split_ap(None) == (None, None)


# ------------------------------------------------------------------ normalization


def test_normalize_minimal_alert(settings):
    adapter = SnortAdapter(settings)
    raw = {
        "timestamp": "11/14-22:13:20.000000",
        "rule": "1:1000001:1",
        "msg": "Test alert",
        "priority": 2,
        "class": "attempted-recon",
        "action": "allowed",
        "proto": "TCP",
        "src_ap": "192.168.1.10:12345",
        "dst_ap": "192.168.1.20:80",
        "dir": "C2S",
    }
    detection = adapter._normalize(raw)
    assert isinstance(detection, Detection)
    assert detection.alert.source == "snort"
    assert detection.alert.severity is Severity.HIGH
    assert detection.alert.title == "Test alert"
    assert detection.alert.rule_id == "1:1000001"
    assert detection.alert.device_id is None  # no devices repo
    assert detection.dedup_key == "snort|1:1000001|192.168.1.10|192.168.1.20"
    assert detection.alert.evidence["sid"] == 1000001
    assert detection.alert.evidence["src_ip"] == "192.168.1.10"
    assert detection.alert.evidence["dst_port"] == 80


def test_normalize_returns_none_for_empty(settings):
    adapter = SnortAdapter(settings)
    assert adapter._normalize({}) is None
    assert adapter._normalize({"rule": "", "msg": ""}) is None


# ------------------------------------------------------------------ reading malformed JSON


def test_read_alerts_skips_malformed(tmp_path):
    settings = FakeSettings(tmp_path, enabled=True)
    adapter = SnortAdapter(settings)
    log_path = Path(settings.snort_alert_log)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text("")
    adapter.start()
    with log_path.open("a") as fh:
        fh.write(
            '{"rule": "1:1:1", "msg": "good"}\n'
            "{not json\n"
            '{"rule": "1:2:1", "msg": "also good"}\n'
            "\n"
            '{"rule": "1:3:1", "msg": "half wri'  # partial last line: left for later
        )
    alerts = adapter._read_alerts()
    assert [a["msg"] for a in alerts] == ["good", "also good"]
    assert adapter.status().malformed_lines == 1
    with log_path.open("a") as fh:
        fh.write('tten"}\n')
    assert [a["msg"] for a in adapter._read_alerts()] == ["half written"]


# Lines exactly as Snort 3 writes them. DEFAULT uses Snort's default alert_json fields;
# CONFIGURED uses the fields chosen in config/snort/snort.lua.example.
DEFAULT_LINE = (
    '{ "timestamp" : "12/15-20:00:01.123456", "pkt_num" : 5, "proto" : "TCP", '
    '"pkt_gen" : "raw", "pkt_len" : 60, "dir" : "C2S", "src_ap" : "192.168.1.50:51000", '
    '"dst_ap" : "203.0.113.9:23", "rule" : "1:1000001:1", "action" : "allow" }'
)
CONFIGURED_LINE = (
    '{ "seconds" : 1765828801, "timestamp" : "26/12/15-20:00:01.123456", '
    '"action" : "allow", "class" : "Attempted Information Leak", "dir" : "C2S", '
    '"dst_addr" : "203.0.113.9", "dst_ap" : "203.0.113.9:23", "dst_port" : 23, '
    '"gid" : 1, "iface" : "br0", "msg" : "SENTRYPI Telnet to the internet", '
    '"pkt_gen" : "raw", "pkt_len" : 60, "priority" : 2, "proto" : "TCP", "rev" : 1, '
    '"rule" : "1:1000001:1", "service" : "telnet", "sid" : 1000001, '
    '"src_addr" : "192.168.1.50", "src_ap" : "192.168.1.50:51000", "src_port" : 51000 }'
)


def test_ingests_real_snort3_lines_and_does_not_replay_on_restart(settings):
    log_path = Path(settings.snort_alert_log)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text("")
    pipeline = FakePipeline()
    adapter = SnortAdapter(settings, pipeline=pipeline)
    adapter.start()
    with log_path.open("a") as fh:
        fh.write(DEFAULT_LINE + "\n" + CONFIGURED_LINE + "\n")
    assert adapter.poll(now=1.0) == 2
    default, configured = (d.alert for d in pipeline.submitted)

    assert default.title == "Snort rule 1:1000001"
    assert default.evidence["src_ip"] == "192.168.1.50"
    assert default.evidence["dst_port"] == 23

    assert configured.title == "SENTRYPI Telnet to the internet"
    assert configured.severity is Severity.HIGH
    assert configured.ts == 1765828801.123456
    assert configured.rule_id == "1:1000001"
    assert configured.evidence["classification"] == "Attempted Information Leak"
    assert configured.evidence["engine"]["service"] == "telnet"
    assert adapter.status().last_alert_ts == configured.ts

    adapter.stop()
    pipeline.submitted.clear()
    adapter.start()
    assert adapter.poll(now=2.0) == 0
    assert pipeline.submitted == []


# ------------------------------------------------------------------ status


def test_status_reflects_adapter(settings, monkeypatch):
    monkeypatch.setattr(Path, "exists", lambda self: True)
    adapter = SnortAdapter(settings)
    st = adapter.status()
    assert isinstance(st, SnortStatus)
    assert st.enabled is True
    assert st.running is False
    assert st.binary == "snort"
    assert st.config == "/usr/local/etc/snort/snort.lua"


def test_adapter_is_noop_when_disabled(settings, monkeypatch):
    monkeypatch.setattr(Path, "exists", lambda self: False)
    adapter = SnortAdapter(settings)
    pipeline = FakePipeline()
    adapter.pipeline = pipeline
    submitted = adapter.poll(now=time.time())
    assert submitted == 0
    assert pipeline.submitted == []
