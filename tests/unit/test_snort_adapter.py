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
        self.snort_config = "/etc/snort/snort.conf"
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


def test_adapter_disabled_when_binary_missing(settings):
    settings.snort_binary = "/nonexistent/snort"
    adapter = SnortAdapter(settings)
    assert adapter.enabled is False
    assert adapter.start() is False
    assert adapter.status().enabled is False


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


def test_parse_timestamp_valid(settings):
    adapter = SnortAdapter(settings)
    ts = adapter._parse_timestamp("11-14-22:13:20.000000")
    assert ts is not None
    # Round-trip: the parsed value should be a plausible epoch (positive, recent).
    assert ts > 1_600_000_000  # after Sept 2020
    assert ts < time.time() + 60  # not in the future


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
        "timestamp": "11-14-22:13:20.000000",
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
    log_path.write_text(
        '{"rule": "1:1:1", "msg": "good"}\n'
        "{not json\n"
        '{"rule": "1:2:1", "msg": "also good"}\n'
        "\n"
    )
    alerts = adapter._read_alerts()
    assert len(alerts) == 2
    assert alerts[0]["msg"] == "good"
    assert alerts[1]["msg"] == "also good"


# ------------------------------------------------------------------ status


def test_status_reflects_adapter(settings, monkeypatch):
    monkeypatch.setattr(Path, "exists", lambda self: True)
    adapter = SnortAdapter(settings)
    st = adapter.status()
    assert isinstance(st, SnortStatus)
    assert st.enabled is True
    assert st.running is False
    assert st.binary == "snort"
    assert st.config == "/etc/snort/snort.conf"


def test_adapter_is_noop_when_disabled(settings, monkeypatch):
    monkeypatch.setattr(Path, "exists", lambda self: False)
    adapter = SnortAdapter(settings)
    pipeline = FakePipeline()
    adapter.pipeline = pipeline
    submitted = adapter.poll(now=time.time())
    assert submitted == 0
    assert pipeline.submitted == []
