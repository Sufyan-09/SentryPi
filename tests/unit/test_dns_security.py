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


def test_normalize_dns_alert(settings):
    adapter = DnsSecurityAdapter(settings)
    raw = {
        "timestamp": "2024-01-15T10:30:45.123456Z",
        "query_type": "A",
        "msg": "example.com",
        "domain": "example.com",
        "client": "1.2.3.4",
        "provider": "pihole",
    }
    detection = adapter._normalize(raw)
    assert detection is not None
    assert detection.alert.source == "dns_security"
    assert detection.alert.severity == Severity.LOW
    assert detection.alert.device_id is None
    assert detection.alert.evidence["sensor"] == "dns_security"
    assert detection.alert.evidence["provider"] == "pihole"
    assert detection.alert.evidence["query_type"] == "A"
    assert detection.alert.evidence["src_ip"] == "1.2.3.4"
    assert detection.alert.evidence["domain"] == "example.com"


def test_normalize_returns_none_for_empty(settings):
    adapter = DnsSecurityAdapter(settings)
    assert adapter._normalize({}) is None


def test_normalize_skips_private_ip(settings):
    adapter = DnsSecurityAdapter(settings)
    raw = {
        "query_type": "A",
        "domain": "example.com",
        "client": "192.168.1.50",
        "provider": "pihole",
    }
    detection = adapter._normalize(raw)
    # 192.168.1.50 is private, should be skipped
    assert detection is None


def test_normalize_allows_public_ip(settings):
    adapter = DnsSecurityAdapter(settings)
    raw = {
        "query_type": "A",
        "domain": "example.com",
        "client": "1.2.3.4",
        "provider": "pihole",
    }
    detection = adapter._normalize(raw)
    assert detection is not None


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
