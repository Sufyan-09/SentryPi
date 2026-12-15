"""M04 — unit tests for Zeek alert adapter.

Tests JSON log parsing and normalization into SentryPi detections.
No Ze binary required — uses fixture data.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sentrypi.core.models import Severity  # noqa: E402
from sentrypi.services.zeek.adapter import ZeekAdapter  # noqa: E402


class FakeSettings:
    """Minimal settings stand-in for adapter tests."""

    def __init__(self, tmp_path, enabled=True):
        self.zeek_enabled = enabled
        self.zeek_log_dir = str(tmp_path / "zeek" / "logs" / "current")
        self.zeek_log_files = ["conn.log", "dns.log", "http.log", "ssl.log", "files.log"]
        self.zeek_poll_interval_s = 5.0


class FakePipeline:
    """Captures submitted detections for assertion."""

    def __init__(self):
        self.submitted: list = []

    def submit(self, detection, *, now=None):
        self.submitted.append(detection)
        return detection  # not deduplicated


# --------------------------------------------------------------------------- settings


@pytest.fixture
def settings(tmp_path):
    return FakeSettings(tmp_path, enabled=True)


@pytest.fixture
def disabled_settings(tmp_path):
    return FakeSettings(tmp_path, enabled=False)


# --------------------------------------------------------------------------- enabled/disabled


def test_adapter_disabled_when_flag_off(disabled_settings, tmp_path):
    adapter = ZeekAdapter(disabled_settings)
    assert adapter.enabled is False
    assert adapter.start() is False
    assert adapter.status().enabled is False


def test_adapter_disabled_when_log_dir_missing(settings, tmp_path):
    settings.zeek_log_dir = str(tmp_path / "nonexistent")
    adapter = ZeekAdapter(settings)
    assert adapter.enabled is False
    assert adapter.start() is False


# --------------------------------------------------------------------------- log reading


def test_read_conn_log(tmp_path):
    settings = FakeSettings(tmp_path, enabled=True)
    adapter = ZeekAdapter(settings)
    log_path = Path(settings.zeek_log_dir) / "conn.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text(
        '{"ts":"2024-01-15T10:30:45.123456Z","uid":"abc123","src_ip":"1.1.1.1","dst_ip":"8.8.8.8","orig_p":12345,"resp_p":443,"proto":"tcp","service":"http","duration":1.5,"orig_bytes":1000,"resp_bytes":2000,"orig_pkts":10,"resp_pkts":8}\n'
        '{"ts":"2024-01-15T10:30:46.123456Z","uid":"def456","src_ip":"1.0.0.1","dst_ip":"8.8.4.4","orig_p":54321,"resp_p":22,"proto":"tcp","service":"ssh","duration":0.5,"orig_bytes":500,"resp_bytes":300,"orig_pkts":5,"resp_pkts":4}\n'
    )
    detections = adapter._read_log_file("conn.log")
    assert len(detections) == 2
    assert detections[0].alert.evidence["src_ip"] == "1.1.1.1"
    assert detections[1].alert.evidence["src_ip"] == "1.0.0.1"


def test_read_log_skips_malformed(tmp_path):
    settings = FakeSettings(tmp_path, enabled=True)
    adapter = ZeekAdapter(settings)
    log_path = Path(settings.zeek_log_dir) / "conn.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text(
        '{"ts":"2024-01-15T10:30:45.123456Z","uid":"abc123","src_ip":"1.1.1.1","dst_ip":"8.8.8.8","proto":"tcp"}\n'
        "not json\n"
        '{"ts":"2024-01-15T10:30:46.123456Z","uid":"def456","src_ip":"1.0.0.1","dst_ip":"8.8.4.4","proto":"udp"}\n'
    )
    detections = adapter._read_log_file("conn.log")
    assert len(detections) == 2


# --------------------------------------------------------------------------- normalization


def test_normalize_conn_alert(settings):
    adapter = ZeekAdapter(settings)
    raw = {
        "ts": "2024-01-15T10:30:45.123456Z",
        "uid": "abc123",
        "src_ip": "1.1.1.1",
        "src_port": 12345,
        "dst_ip": "8.8.8.8",
        "dst_port": 80,
        "proto": "tcp",
        "service": "http",
        "duration": 1.5,
        "orig_bytes": 1000,
        "resp_bytes": 2000,
        "orig_pkts": 10,
        "resp_pkts": 8,
    }
    detection = adapter._normalize(raw, "conn.log")
    assert detection is not None
    assert detection.alert.source == "zeek"
    assert detection.alert.severity == Severity.MEDIUM
    assert detection.alert.rule_id is None
    assert detection.alert.device_id is None
    assert detection.alert.evidence["sensor"] == "zeek"
    assert detection.alert.evidence["log_file"] == "conn.log"
    assert detection.alert.evidence["proto"] == "tcp"
    assert detection.alert.evidence.get("src_ip") == "1.1.1.1"
    assert detection.alert.evidence.get("dst_ip") == "8.8.8.8"


def test_unparsable_timestamp_falls_back_to_ingest_time(settings):
    """Regression (mypy arg-type): ts=None used to reach Alert, breaking ordering."""
    import time

    adapter = ZeekAdapter(settings)
    raw = {"ts": "not-a-time", "uid": "u1", "src_ip": "1.1.1.1", "dst_ip": "8.8.8.8",
           "proto": "tcp", "service": "http", "orig_bytes": 10}
    before = time.time()
    detection = adapter._normalize(raw, "conn.log")
    assert detection is not None
    assert isinstance(detection.alert.ts, float) and detection.alert.ts >= before
    assert detection.alert.evidence["ts_source"] == "ingest_time"


def test_normalize_returns_none_for_empty(settings):
    adapter = ZeekAdapter(settings)
    assert adapter._normalize({}, "conn.log") is None


def test_normalize_returns_none_for_private_ip(settings):
    adapter = ZeekAdapter(settings)
    raw = {
        "ts": "2024-01-15T10:30:45.123456Z",
        "uid": "abc123",
        "orig_h": "192.168.1.50",
        "orig_p": 12345,
        "resp_h": "192.168.1.1",
        "resp_p": 53,
        "proto": "udp",
    }
    detection = adapter._normalize(raw, "dns.log")
    assert detection is None


# --------------------------------------------------------------------------- status


def test_status_reflects_adapter(settings, tmp_path):
    settings.zeek_log_dir = str(tmp_path / "zeek" / "logs" / "current")
    Path(settings.zeek_log_dir).mkdir(parents=True, exist_ok=True)
    adapter = ZeekAdapter(settings)
    st = adapter.status()
    assert st.enabled is True
    assert st.running is False
    assert st.log_dir == settings.zeek_log_dir


def test_adapter_is_noop_when_disabled(settings, monkeypatch):
    import pathlib

    monkeypatch.setattr(pathlib.Path, "exists", lambda self: False)
    adapter = ZeekAdapter(settings)
    pipeline = FakePipeline()
    adapter.pipeline = pipeline
    submitted = adapter.poll(now=1000.0)
    assert submitted == 0
    assert pipeline.submitted == []
