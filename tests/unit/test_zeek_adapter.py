"""M04 — unit tests for Zeek alert adapter.

Tests JSON log parsing and normalization into SentryPi detections.
No Ze binary required — uses fixture data.
"""

from __future__ import annotations

import json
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
        self.zeek_log_files = ["notice.log", "conn.log"]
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


# --------------------------------------------------------------------------- real Zeek output
# Records below use the field names and timestamp format Zeek's JSON writer produces
# by default (``@load policy/tuning/json-logs.zeek``): dotted ``id.*`` keys and epoch
# seconds as JSON numbers.

CONN_RECORD = {
    "ts": 1765828801.123456, "uid": "CHhAvVGS1DHFjwGM9", "id.orig_h": "192.168.1.50",
    "id.orig_p": 51234, "id.resp_h": "93.184.216.34", "id.resp_p": 443, "proto": "tcp",
    "service": "ssl", "duration": 1.5, "orig_bytes": 1000, "resp_bytes": 2000,
    "conn_state": "SF", "missed_bytes": 0, "history": "ShADadFf",
}

NOTICE_RECORD = {
    "ts": 1765828802.5, "note": "Scan::Port_Scan",
    "msg": "192.168.1.66 scanned at least 15 unique ports of host 192.168.1.10 in 0m2s",
    "sub": "local", "src": "192.168.1.66", "dst": "192.168.1.10",
    "actions": ["Notice::ACTION_LOG"], "suppress_for": 3600.0,
}

CERT_NOTICE = {
    "ts": 1765828803.0, "uid": "C4J4Th3PJpwUYZZ6gc", "id.orig_h": "192.168.1.50",
    "id.orig_p": 51000, "id.resp_h": "203.0.113.9", "id.resp_p": 443, "proto": "tcp",
    "note": "SSL::Invalid_Server_Cert",
    "msg": "SSL certificate validation failed with (self signed certificate)",
    "sub": "CN=evil.example", "src": "192.168.1.50", "dst": "203.0.113.9", "p": 443,
}


def _write(settings, name, records, mode="w"):
    path = Path(settings.zeek_log_dir) / name
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open(mode, encoding="utf-8") as fh:
        for record in records:
            fh.write((record if isinstance(record, str) else json.dumps(record)) + "\n")


def test_conn_records_never_become_alerts(settings):
    """Regression: every connection used to become a MEDIUM alert (or crash the tick)."""
    _write(settings, "conn.log", [])
    _write(settings, "notice.log", [])
    pipeline = FakePipeline()
    adapter = ZeekAdapter(settings, pipeline=pipeline)
    assert adapter.start() is True
    _write(settings, "conn.log", [dict(CONN_RECORD, uid=f"C{i}") for i in range(50)], mode="a")
    assert adapter.poll(now=1.0) == 0
    assert pipeline.submitted == []
    assert adapter.status().skipped == 50
    assert adapter.status().errors == 0


def test_notice_becomes_alert_with_real_fields(settings):
    _write(settings, "notice.log", [])
    pipeline = FakePipeline()
    adapter = ZeekAdapter(settings, pipeline=pipeline)
    adapter.start()
    _write(settings, "notice.log", [NOTICE_RECORD, CERT_NOTICE], mode="a")
    assert adapter.poll(now=1.0) == 2
    scan, cert = (d.alert for d in pipeline.submitted)
    assert scan.title == "Zeek notice: Scan::Port_Scan"
    assert scan.ts == pytest.approx(1765828802.5)
    assert scan.evidence["src_ip"] == "192.168.1.66"
    assert scan.evidence["dst_ip"] == "192.168.1.10"
    assert scan.severity == Severity.MEDIUM
    assert cert.evidence["src_ip"] == "192.168.1.50"
    assert cert.evidence["dst_ip"] == "203.0.113.9"
    assert cert.evidence["dst_port"] == 443
    assert cert.description.endswith("(CN=evil.example)")
    assert pipeline.submitted[1].dedup_key == "zeek|SSL::Invalid_Server_Cert|192.168.1.50|203.0.113.9"


def test_iso_and_nested_id_records_are_accepted(settings):
    adapter = ZeekAdapter(settings)
    raw = {
        "ts": "2026-12-15T20:00:02.500000Z", "note": "Scan::Address_Scan", "msg": "m",
        "id": {"orig_h": "192.168.1.66", "orig_p": 1, "resp_h": "192.168.1.10", "resp_p": 22},
    }
    detection = adapter._normalize(raw, "notice.log")
    assert detection is not None
    assert detection.alert.evidence["src_ip"] == "192.168.1.66"
    assert detection.alert.evidence["dst_port"] == 22
    assert "ts_source" not in detection.alert.evidence


def test_does_not_replay_existing_notices_on_start(settings):
    _write(settings, "notice.log", [NOTICE_RECORD])
    pipeline = FakePipeline()
    adapter = ZeekAdapter(settings, pipeline=pipeline)
    adapter.start()
    assert adapter.poll(now=1.0) == 0


def test_line_read_while_zeek_is_writing_it_is_not_lost(settings):
    """Regression: a half-written line was consumed as malformed and the notice lost."""
    _write(settings, "notice.log", [])
    pipeline = FakePipeline()
    adapter = ZeekAdapter(settings, pipeline=pipeline)
    adapter.start()
    path = Path(settings.zeek_log_dir) / "notice.log"
    line = json.dumps(NOTICE_RECORD) + "\n"
    with path.open("a", encoding="utf-8") as fh:
        fh.write(line[:40])
    assert adapter.poll(now=1.0) == 0
    with path.open("a", encoding="utf-8") as fh:
        fh.write(line[40:])
    assert adapter.poll(now=2.0) == 1
    assert adapter.status().malformed_lines == 0


def test_rotation_is_detected_even_when_the_new_file_is_larger(settings):
    """Regression: rotation was detected only when the new file was smaller."""
    _write(settings, "notice.log", [])
    pipeline = FakePipeline()
    adapter = ZeekAdapter(settings, pipeline=pipeline)
    adapter.start()
    _write(settings, "notice.log", [NOTICE_RECORD], mode="a")
    assert adapter.poll(now=1.0) == 1
    path = Path(settings.zeek_log_dir) / "notice.log"
    path.rename(path.with_name("notice.2026-12-15-20-00-00.log"))
    notices = [dict(NOTICE_RECORD, note=f"Test::N{i}") for i in range(6)]
    _write(settings, "notice.log", notices)
    assert adapter.poll(now=2.0) == 6


def test_bad_record_is_counted_not_raised(settings, monkeypatch):
    _write(settings, "notice.log", [])
    pipeline = FakePipeline()
    adapter = ZeekAdapter(settings, pipeline=pipeline)
    adapter.start()

    def boom(*_args):
        raise RuntimeError("bad record")

    monkeypatch.setattr(adapter, "_endpoints", boom)
    _write(settings, "notice.log", [NOTICE_RECORD, "not json"], mode="a")
    assert adapter.poll(now=1.0) == 0
    assert adapter.status().errors == 1
    assert adapter.status().malformed_lines == 1
    assert "bad record" in (adapter.status().last_error or "")


def test_unparsable_timestamp_falls_back_to_ingest_time(settings):
    """Regression (mypy arg-type): ts=None used to reach Alert, breaking ordering."""
    import time

    adapter = ZeekAdapter(settings)
    before = time.time()
    detection = adapter._normalize(dict(NOTICE_RECORD, ts="not-a-time"), "notice.log")
    assert detection is not None
    assert isinstance(detection.alert.ts, float) and detection.alert.ts >= before
    assert detection.alert.evidence["ts_source"] == "ingest_time"


def test_normalize_returns_none_for_empty(settings):
    adapter = ZeekAdapter(settings)
    assert adapter._normalize({}, "notice.log") is None
    assert adapter._normalize(CONN_RECORD, "conn.log") is None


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


# --------------------------------------------------------------------------- network events
def test_traffic_records_become_network_events(settings, tmp_path):
    from sentrypi.storage.db import Database
    from sentrypi.storage.repos import NetworkEventRepo

    db = Database(tmp_path / "t.db")
    db.migrate()
    repo = NetworkEventRepo(db)
    settings.zeek_log_files = ["notice.log", "conn.log", "dns.log", "http.log", "ssl.log"]
    for name in settings.zeek_log_files:
        _write(settings, name, [])
    adapter = ZeekAdapter(settings, pipeline=FakePipeline(), network=repo)
    adapter.start()
    _write(settings, "conn.log", [CONN_RECORD], mode="a")
    _write(settings, "dns.log", [{
        "ts": 1765828801.0, "uid": "Cdns1", "id.orig_h": "192.168.1.50", "id.orig_p": 5353,
        "id.resp_h": "192.168.1.1", "id.resp_p": 53, "proto": "udp", "query": "example.com",
        "qtype_name": "A", "rcode_name": "NOERROR", "answers": ["93.184.216.34"],
    }], mode="a")
    _write(settings, "http.log", [{
        "ts": 1765828802.0, "uid": "Chttp1", "id.orig_h": "192.168.1.50", "id.orig_p": 50000,
        "id.resp_h": "93.184.216.34", "id.resp_p": 80, "method": "GET", "host": "example.com",
        "uri": "/index.html", "status_code": 200, "user_agent": "curl/8",
    }], mode="a")
    _write(settings, "ssl.log", [{
        "ts": 1765828803.0, "uid": "CHhAvVGS1DHFjwGM9", "id.orig_h": "192.168.1.50",
        "id.orig_p": 51234, "id.resp_h": "93.184.216.34", "id.resp_p": 443,
        "version": "TLSv13", "server_name": "example.com", "established": True,
    }, "not json"], mode="a")
    assert adapter.poll(now=1.0) == 0
    assert adapter.status().network_events == 4
    rows = repo.search(ip="192.168.1.50")
    assert [r["kind"] for r in rows] == ["ssl", "http", "conn", "dns"]
    by_kind = {r["kind"]: r for r in rows}
    assert by_kind["conn"]["bytes_out"] == 1000 and by_kind["conn"]["dst_port"] == 443
    assert by_kind["conn"]["summary"].endswith("1000 B out, 2.0 KB in, completed")
    assert by_kind["dns"]["summary"] == "DNS A example.com → 93.184.216.34"
    assert by_kind["http"]["summary"] == "GET example.com/index.html → 200"
    assert by_kind["http"]["data"]["user_agent"] == "curl/8"
    assert by_kind["ssl"]["summary"] == "TLS TLSv13 example.com"
    # The connection and its TLS session share Zeek's uid, so they can be joined.
    assert {r["kind"] for r in repo.search(uid="CHhAvVGS1DHFjwGM9")} == {"conn", "ssl"}
    assert repo.search(text="example.com", kinds=["dns"])[0]["uid"] == "Cdns1"
    assert repo.purge_before(1765828802.5) == 3
