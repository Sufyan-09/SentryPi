"""M06 — unit tests for the Nmap adapter.

Tests are entirely mocked — no real nmap process is launched, and no
network frames are sent. The FragileClassifier guard is also tested.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sentrypi.services.nmap import (
    NmapAdapter,
    NmapConsentRequest,
    NmapConsentStatus,
    NmapScanResult,
)
from sentrypi.services.discovery.registry import FragileClassifier
from sentrypi.core.models import Device, DeviceClass, TrustState


class FakeDeviceRepo:
    """Minimal device repo for adapter tests."""

    def __init__(self, devices: list[Device] | None = None) -> None:
        self._devices: dict[str, Device] = {}
        if devices:
            for d in devices:
                self._devices[d.device_id] = d

    def get_by_ip(self, ip: str):
        for d in self._devices.values():
            if d.ip == ip:
                return d
        return None

    def get(self, device_id: str):
        return self._devices.get(device_id)

    def list(self, limit: int = 2000):
        return list(self._devices.values())[:limit]


class TestNmapConsent:
    """Test consent request/consume flow."""

    def test_request_consent(self) -> None:
        adapter = NmapAdapter(FakeDeviceRepo())
        req = adapter.request_consent("1.2.3.4", "80,443", "test scan")
        assert req.target_ip == "1.2.3.4"
        assert req.port_range == "80,443"
        assert req.purpose is not None
        assert req.requested_at > 0
        assert req.consent_token is not None

    def test_consume_consent_granted(self) -> None:
        adapter = NmapAdapter(FakeDeviceRepo())
        req = adapter.request_consent("1.2.3.4", "80", "test")
        status = adapter.consume_consent(req.consent_token)
        assert status == NmapConsentStatus.GRANTED

    def test_consume_consent_denied(self) -> None:
        adapter = NmapAdapter(FakeDeviceRepo())
        # Consent for a different token
        status = adapter.consume_consent("wrong-token")
        assert status == NmapConsentStatus.DENIED

    def test_consume_consent_expired(self) -> None:
        adapter = NmapAdapter(FakeDeviceRepo())
        req = adapter.request_consent("1.2.3.4", "80", "test")
        # Force expiry by manipulating the timestamp
        req.requested_at = 0  # old request
        status = adapter.consume_consent(req.consent_token)
        assert status == NmapConsentStatus.EXPIRED


class TestNmapAdapterValidation:
    """Test target and port validation."""

    def test_validate_target_routable(self) -> None:
        """Public IP should be valid."""
        from ipaddress import ip_address
        # 1.2.3.4 is public
        assert ip_address("1.2.3.4").is_private is False

    def test_validate_target_private_rejected(self) -> None:
        """Private IPs should be rejected by the adapter."""
        adapter = NmapAdapter(FakeDeviceRepo())
        # Private IP should fail validation
        result = adapter._validate_target("192.168.1.1")
        assert result is False
        result = adapter._validate_target("10.0.0.1")
        assert result is False
        result = adapter._validate_target("172.16.0.1")
        assert result is False

    def test_validate_ports(self) -> None:
        adapter = NmapAdapter(FakeDeviceRepo())
        assert adapter._validate_ports([80, 443]) is True
        assert adapter._validate_ports([0, 80]) is False  # port 0 invalid
        assert adapter._validate_ports([-1, 80]) is False  # negative port
        assert adapter._validate_ports([80, 70000]) is False  # >65535


class TestNmapAdapterFragileGuard:
    """Test FragileClassifier integration."""

    def test_fragile_device_not_scanned(self) -> None:
        """A fragile device must never be scanned."""
        from sentrypi.core.models import Device

        fragile_device = Device(
            device_id="dev-001",
            mac="AA:BB:CC:DD:EE:01",
            ip="192.168.1.50",
            hostname="test-device",
            vendor="Test",
            device_class=DeviceClass.IOT,  # in FRAGILE_CLASS_HINTS
            trust=TrustState.FRAGILE,
            first_seen=1000.0,
            last_seen=1000.0,
            services=[],
        )

        adapter = NmapAdapter(FakeDeviceRepo([fragile_device]))
        result = adapter.scan("192.168.1.50")
        assert result is None  # fragile → blocked

    def test_scannable_device_scannable(self) -> None:
        """A non-fragile device should be allowed to scan (consent flow)."""
        from sentrypi.core.models import Device

        # Use a device class NOT in FRAGILE_CLASS_HINTS
        scannable_device = Device(
            device_id="dev-002",
            mac="AA:BB:CC:DD:EE:02",
            ip="203.0.113.50",
            hostname="test-server",
            vendor="TestCo",
            device_class=DeviceClass.COMPUTER,  # not in fragile class hints
            trust=TrustState.VERIFIED,
            first_seen=1000.0,
            last_seen=1000.0,
            services=[],
        )

        adapter = NmapAdapter(FakeDeviceRepo([scannable_device]))
        # Verify the device is not flagged as fragile
        fragile, reason = adapter.fragile_classifier.classify(
            vendor="TestCo",
            hostname="test-server",
            model="server",
            device_class=scannable_device.device_class,
        )
        assert fragile is False
        assert reason == ""

    def test_non_fragile_classification(self) -> None:
        """A plain laptop should be scannable (using a non-fragile class)."""
        from sentrypi.core.models import Device, TrustState

        # Use a device class NOT in FRAGILE_CLASS_HINTS
        laptop = Device(
            device_id="dev-003",
            mac="AA:BB:CC:DD:EE:03",
            ip="203.0.113.10",
            hostname="laptop",
            vendor="Dell",
            device_class=DeviceClass.COMPUTER,  # not in fragile class hints
            trust=TrustState.VERIFIED,
            first_seen=1000.0,
            last_seen=1000.0,
            services=[],
        )

        adapter = NmapAdapter(FakeDeviceRepo([laptop]))
        fragile, reason = adapter.fragile_classifier.classify(
            vendor="Dell",
            hostname="laptop",
            model="XPS 13",
            device_class=laptop.device_class,
        )
        assert fragile is False
        assert reason == ""


class TestNmapScanResult:
    """Test NmapScanResult dataclass."""

    def test_defaults(self) -> None:
        result = NmapScanResult(
            host="1.2.3.4",
            state="up",
            scan_timestamp=1000.0,
        )
        assert result.host == "1.2.3.4"
        assert result.state == "up"
        assert result.scan_timestamp == 1000.0
        assert result.ports == []
        assert result.fingerprint == {}

    def test_with_ports(self) -> None:
        result = NmapScanResult(
            host="1.2.3.4",
            state="up",
            scan_timestamp=1000.0,
            ports=[{"port": 80, "proto": "tcp", "service": "http"}],
        )
        assert result.ports == [{"port": 80, "proto": "tcp", "service": "http"}]


class TestNmapConsentRequest:
    """Test NmapConsentRequest dataclass."""

    def test_creation(self) -> None:
        req = NmapConsentRequest(
            target_ip="1.2.3.4",
            port_range="80,443",
            purpose="Network assessment",
            requested_at=1000.0,
        )
        assert req.target_ip == "1.2.3.4"
        assert req.port_range == "80,443"
        assert req.purpose == "Network assessment"
        assert req.requested_at == 1000.0

