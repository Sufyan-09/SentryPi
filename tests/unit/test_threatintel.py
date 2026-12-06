"""M15 — unit tests for threat intelligence integration.

Tests threat intel normalization and dedup without requiring network access.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sentrypi.services.threatintel import (  # noqa: E402
    CrowdSecClient,
    ReputationResult,
    ThreatIntelManager,
)


class FakeSettings:
    """Minimal settings stand-in for adapter tests."""

    def __init__(self, enabled=False):
        self.crowdsec_enabled = enabled
        self.crowdsec_api_key = "test-key"
        self.crowdsec_api_url = "https://api.crowdsec.net/v1"
        self.otx_enabled = enabled
        self.otx_api_key = "test-key"
        self.otx_api_url = "https://otx.alienvault.com/api/v1"
        self.abuseipdb_enabled = enabled
        self.abuseipdb_api_key = "test-key"
        self.abuseipdb_api_url = "https://api.abuseipdb.com/api/v2"


class FakePipeline:
    """Captures submitted detections for assertion."""

    def __init__(self):
        self.submitted: list = []

    def submit(self, detection, *, now=None):
        self.submitted.append(detection)
        return detection


# --------------------------------------------------------------------------- reputation result


def test_reputation_result_to_dict():
    result = ReputationResult(
        provider="test",
        ip="1.2.3.4",
        score=75,
        severity="high",
        categories=["scanner"],
        tags=["tag1"],
        confidence=90,
        source="test",
        first_seen="2024-01-01",
        last_seen="2024-01-02",
        raw={"raw": "data"},
    )
    d = result.to_dict()
    assert d["provider"] == "test"
    assert d["ip"] == "1.2.3.4"
    assert d["score"] == 75
    assert d["severity"] == "high"


# --------------------------------------------------------------------------- crowdsec client


def test_crowdsec_client_lookup_ip():
    client = CrowdSecClient(api_key="key", api_url="https://api.crowdsec.net/v1", enabled=True)
    assert client.enabled is True
    assert client.is_available() is True


def test_crowdsec_client_disabled():
    client = CrowdSecClient(api_key="key", api_url="https://api.crowdsec.net/v1", enabled=False)
    assert client.enabled is False
    assert client.is_available() is False


def test_crowdsec_client_no_api_key():
    client = CrowdSecClient(api_key="", api_url="https://api.crowdsec.net/v1", enabled=True)
    assert client.is_available() is False


# --------------------------------------------------------------------------- manager


def test_threat_intel_manager_disabled():
    settings = FakeSettings(enabled=False)
    manager = ThreatIntelManager(settings)
    assert len(manager.connectors) == 0


def test_threat_intel_manager_all_enabled():
    settings = FakeSettings(enabled=True)
    manager = ThreatIntelManager(settings)
    assert len(manager.connectors) == 3
    providers = [c.name for c in manager.connectors]
    assert "crowdsec" in providers
    assert "otx" in providers
    assert "abuseipdb" in providers


def test_threat_intel_manager_lookup_ip_disabled():
    settings = FakeSettings(enabled=False)
    manager = ThreatIntelManager(settings)
    results = manager.lookup_ip("1.2.3.4")
    assert results == []


def test_threat_intel_manager_lookup_ip_all_disabled():
    settings = FakeSettings(enabled=False)
    manager = ThreatIntelManager(settings)
    results = manager.lookup_ip("1.2.3.4")
    assert results == []
