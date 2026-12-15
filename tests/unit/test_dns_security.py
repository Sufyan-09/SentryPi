"""M17 — unit tests for DNS security adapter.

Tests DNS query log parsing and normalization into SentryPi detections.
No Pi-hole or AdGuard Home required — uses fixture data.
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
from sentrypi.services.dns_security.adapter import DnsSecurityAdapter  # noqa: E402


class FakeSettings:
    """Minimal settings stand-in for adapter tests."""

    def __init__(self, tmp_path, enabled=True):
        self.dns_security_enabled = enabled
        self.dns_security_log_path = str(tmp_path / "dns" / "query.log")


class FakePipeline:
    """Captures submitted detections for assertion."""

    def __init__(self):
        self.submitted: list = []

    def submit(self, detection, *, now=None):
        self.submitted.append(detection)
        return detection


# --------------------------------------------------------------------------- settings


@pytest.fixture
def settings(tmp_path):
    return FakeSettings(tmp_path, enabled=True)


@pytest.fixture
def disabled_settings(tmp_path):
    return FakeSettings(tmp_path, enabled=False)


# --------------------------------------------------------------------------- enabled/disabled


def test_adapter_disabled_when_flag_off(disabled_settings, tmp_path):
    adapter = DnsSecurityAdapter(disabled_settings)
    assert adapter.enabled is False
    assert adapter.start() is False
    assert adapter.status().enabled is False


def test_adapter_disabled_when_log_missing(settings, tmp_path):
    settings.dns_security_log_path = str(tmp_path / "nonexistent.log")
    adapter = DnsSecurityAdapter(settings)
    assert adapter.enabled is False
    assert adapter.start() is False


# --------------------------------------------------------------------------- log reading


def test_read_pihole_log(tmp_path):
    settings = FakeSettings(tmp_path, enabled=True)
    adapter = DnsSecurityAdapter(settings)
    log_path = Path(settings.dns_security_log_path)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text(
        "Aug  5 14:22:33 dnsmasq[1234]: query[A] example.com from 192.168.1.50\n"
        "Aug  5 14:22:34 dnsmasq[1234]: query[AAAA] example.com from 192.168.1.50\n"
        "Aug  5 14:22:35 dnsmasq[1234]: query[A] evil-domain.com from 192.168.1.51\n"
    )
    records = adapter._read_log()
    assert len(records) == 3
    assert records[0]["query_type"] == "A"
    assert records[0]["domain"] == "example.com"
    assert records[0]["client"] == "192.168.1.50"
    assert records[2]["query_type"] == "A"
    assert records[2]["domain"] == "evil-domain.com"


def test_read_log_skips_malformed(tmp_path):
    settings = FakeSettings(tmp_path, enabled=True)
    adapter = DnsSecurityAdapter(settings)
    log_path = Path(settings.dns_security_log_path)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text(
        "Aug  5 14:22:33 dnsmasq[1234]: query[A] example.com from 192.168.1.50\n"
        "not a log line\n"
        "Aug  5 14:22:35 dnsmasq[1234]: query[A] test.com from 192.168.1.51\n"
    )
    records = adapter._read_log()
    assert len(records) == 2


# --------------------------------------------------------------------------- normalization


def test_normalize_blocked_query_from_lan_client(settings):
    """A LAN device looking up a blocked domain is the signal, so it must alert."""
    adapter = DnsSecurityAdapter(settings)
    raw = {
        "domain": "evil-c2.example",
        "client": "192.168.1.50",
        "provider": "pihole",
        "blocked": True,
        "block_reason": "gravity blocked",
    }
    detection = adapter._normalize(raw)
    assert detection is not None
    assert detection.alert.source == "dns_security"
    assert detection.alert.severity == Severity.LOW
    assert detection.alert.title == "Blocked DNS lookup: evil-c2.example"
    assert detection.alert.evidence["sensor"] == "dns_security"
    assert detection.alert.evidence["provider"] == "pihole"
    assert detection.alert.evidence["src_ip"] == "192.168.1.50"
    assert detection.alert.evidence["block_reason"] == "gravity blocked"
    assert detection.dedup_key == "dns|blocked|evil-c2.example|192.168.1.50"


def test_normalize_returns_none_for_empty(settings):
    adapter = DnsSecurityAdapter(settings)
    assert adapter._normalize({}) is None


def test_normalize_ignores_ordinary_queries(settings):
    """Unblocked queries are traffic, not detections, whatever the client address."""
    adapter = DnsSecurityAdapter(settings)
    for client in ("192.168.1.50", "1.2.3.4"):
        raw = {"query_type": "A", "domain": "example.com", "client": client, "provider": "pihole"}
        assert adapter._normalize(raw) is None


# Real Pi-hole output: the client is on the query line, the verdict on the next line.
PIHOLE_LOG = (
    "Dec 15 20:00:01 dnsmasq[812]: query[A] www.example.com from 192.168.1.20\n"
    "Dec 15 20:00:01 dnsmasq[812]: forwarded www.example.com to 1.1.1.1\n"
    "Dec 15 20:00:01 dnsmasq[812]: reply www.example.com is 93.184.216.34\n"
    "Dec 15 20:00:02 dnsmasq[812]: query[A] evil-c2.example from 192.168.1.50\n"
    "Dec 15 20:00:02 dnsmasq[812]: gravity blocked evil-c2.example is 0.0.0.0\n"
    "Dec 15 20:00:03: query[AAAA] tracker.example from 192.168.1.51\n"
    "Dec 15 20:00:03: regex denied tracker.example is ::\n"
)


def _write_log(settings, text, mode="w"):
    path = Path(settings.dns_security_log_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open(mode, encoding="utf-8") as fh:
        fh.write(text)


def test_poll_pihole_log_alerts_only_on_blocks(settings):
    _write_log(settings, "")
    pipeline = FakePipeline()
    adapter = DnsSecurityAdapter(settings, pipeline=pipeline)
    assert adapter.start() is True
    _write_log(settings, PIHOLE_LOG, mode="a")
    assert adapter.poll(now=1.0) == 2
    got = {(d.alert.evidence["domain"], d.alert.evidence["src_ip"]) for d in pipeline.submitted}
    assert got == {("evil-c2.example", "192.168.1.50"), ("tracker.example", "192.168.1.51")}


def test_poll_does_not_replay_existing_log_on_start(settings):
    _write_log(settings, PIHOLE_LOG)
    pipeline = FakePipeline()
    adapter = DnsSecurityAdapter(settings, pipeline=pipeline)
    adapter.start()
    assert adapter.poll(now=1.0) == 0
    assert pipeline.submitted == []


def test_line_read_while_pihole_is_writing_it_is_not_lost(settings):
    """Regression: a half-written block line was consumed and the alert lost."""
    _write_log(settings, "")
    pipeline = FakePipeline()
    adapter = DnsSecurityAdapter(settings, pipeline=pipeline)
    adapter.start()
    _write_log(
        settings,
        "Dec 15 20:00:01 dnsmasq[1]: query[A] evil.example from 192.168.1.5\n"
        "Dec 15 20:00:01 dnsmasq[1]: gravity blo",
        mode="a",
    )
    assert adapter.poll(now=1.0) == 0
    _write_log(settings, "cked evil.example is 0.0.0.0\n", mode="a")
    assert adapter.poll(now=2.0) == 1
    assert pipeline.submitted[0].alert.evidence["src_ip"] == "192.168.1.5"


def test_poll_follows_a_rotated_log(settings):
    _write_log(settings, "")
    pipeline = FakePipeline()
    adapter = DnsSecurityAdapter(settings, pipeline=pipeline)
    adapter.start()
    _write_log(settings, PIHOLE_LOG, mode="a")
    assert adapter.poll(now=1.0) == 2
    path = Path(settings.dns_security_log_path)
    path.rename(path.with_name("query.log.1"))
    _write_log(settings, PIHOLE_LOG + PIHOLE_LOG.replace("evil-c2", "other-c2"))
    assert adapter.poll(now=2.0) == 4


def test_poll_adguard_json_querylog(settings):
    _write_log(settings, "")
    pipeline = FakePipeline()
    adapter = DnsSecurityAdapter(settings, pipeline=pipeline)
    adapter.start()
    _write_log(
        settings,
        '{"T":"2026-12-15T20:00:01Z","QH":"ok.example","QT":"A","IP":"192.168.1.20",'
        '"Result":{},"Elapsed":1200}\n'
        '{"T":"2026-12-15T20:00:02Z","QH":"evil-c2.example","QT":"A","IP":"192.168.1.50",'
        '"Result":{"IsFiltered":true,"Reason":3},"Elapsed":900}\n',
        mode="a",
    )
    assert adapter.poll(now=1.0) == 1
    alert = pipeline.submitted[0].alert
    assert alert.evidence["provider"] == "adguard"
    assert alert.evidence["domain"] == "evil-c2.example"
    assert alert.evidence["src_ip"] == "192.168.1.50"


# --------------------------------------------------------------------------- status


def test_status_reflects_adapter(settings, tmp_path):
    settings.dns_security_log_path = str(tmp_path / "dns" / "query.log")
    Path(settings.dns_security_log_path).parent.mkdir(parents=True, exist_ok=True)
    Path(settings.dns_security_log_path).touch()
    adapter = DnsSecurityAdapter(settings)
    st = adapter.status()
    assert st.enabled is True
    assert st.running is False
    assert st.log_path == settings.dns_security_log_path


def test_adapter_is_noop_when_disabled(settings, monkeypatch):
    import pathlib

    monkeypatch.setattr(pathlib.Path, "exists", lambda self: False)
    adapter = DnsSecurityAdapter(settings)
    pipeline = FakePipeline()
    adapter.pipeline = pipeline
    submitted = adapter.poll(now=1000.0)
    assert submitted == 0
    assert pipeline.submitted == []
