"""M06 — unit tests for the Nmap adapter.

Tests are entirely mocked — no real nmap process is launched, and no
network frames are sent. The FragileClassifier guard is also tested.
"""

from __future__ import annotations

import time

from sentrypi.core.models import Device, DeviceClass, TrustState
from sentrypi.services.nmap import (
    NmapAdapter,
    NmapConsentRequest,
    NmapConsentStatus,
    NmapScanResult,
)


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

    def test_private_lan_targets_are_accepted(self) -> None:
        adapter = NmapAdapter(FakeDeviceRepo())
        for ip in ("192.168.1.1", "10.0.0.1", "172.16.0.1", "100.64.0.9", "fd00::1",
                   "::ffff:192.168.1.1"):
            assert adapter._validate_target(ip) is True, ip

    def test_public_and_special_targets_are_refused(self) -> None:
        """Safety: the appliance must never be pointed at hosts on the internet.

        The original implementation had this inverted (public allowed, LAN refused).
        """
        adapter = NmapAdapter(FakeDeviceRepo())
        for ip in ("1.2.3.4", "8.8.8.8", "2001:4860:4860::8888", "127.0.0.1", "::1",
                   "169.254.1.1", "fe80::1", "224.0.0.1", "0.0.0.0", "203.0.113.5",
                   # Python's is_private says True for all of these:
                   "255.255.255.255", "240.0.0.1", "0.1.2.3", "192.0.0.8", "198.18.0.1",
                   "2001:db8::1", "64:ff9b:1::808:808", "100::1", "2001:2::1",
                   "::ffff:8.8.8.8", "not-an-ip", ""):
            assert adapter._validate_target(ip) is False, ip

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



# ---------------------------------------------------------------------------
# Consent is a real two-step gate; scan() never approves its own request.
# ---------------------------------------------------------------------------
LAN_IP = "192.168.1.40"


def _laptop(ip: str = LAN_IP, **overrides) -> Device:
    fields = dict(
        device_id="dev-lap", mac="AA:BB:CC:DD:EE:40", ip=ip, hostname="study-laptop",
        vendor="Dell", device_class=DeviceClass.COMPUTER, trust=TrustState.VERIFIED,
        first_seen=1000.0, last_seen=1000.0, services=[],
    )
    fields.update(overrides)
    return Device(**fields)


class RecordingScanner:
    def __init__(self, result=None):
        self.calls: list[tuple[str, list[int]]] = []
        self.result = result if result is not None else {
            "state": "up",
            "ports": [{"port": 22, "proto": "tcp", "service": "ssh"},
                      {"port": 80, "proto": "tcp", "service": "http"}],
        }

    def __call__(self, ip, ports):
        self.calls.append((ip, list(ports)))
        return self.result


class RecordingPipeline:
    def __init__(self):
        self.submitted = []

    def submit(self, detection, *, now):
        self.submitted.append(detection)
        return detection.alert


class TestConsentGate:
    def test_scan_without_a_token_never_touches_the_network(self):
        scanner = RecordingScanner()
        adapter = NmapAdapter(FakeDeviceRepo([_laptop()]), scanner=scanner)
        assert adapter.scan(LAN_IP, [22, 80]) is None
        assert scanner.calls == []

    def test_requested_but_unapproved_token_is_not_enough(self):
        """Regression: scan() used to request and consume consent by itself."""
        scanner = RecordingScanner()
        adapter = NmapAdapter(FakeDeviceRepo([_laptop()]), scanner=scanner)
        req = adapter.scan_request(LAN_IP, [22, 80])
        assert req is not None and req.status is NmapConsentStatus.PENDING
        assert adapter.scan(LAN_IP, [22, 80], consent_token=req.consent_token) is None
        assert scanner.calls == []

    def test_approved_token_runs_exactly_one_scan(self):
        scanner = RecordingScanner()
        adapter = NmapAdapter(FakeDeviceRepo([_laptop()]), scanner=scanner)
        req = adapter.scan_request(LAN_IP, [80, 22])
        assert adapter.grant_consent(req.consent_token) is NmapConsentStatus.GRANTED
        result = adapter.scan(LAN_IP, [22, 80], consent_token=req.consent_token)
        assert result is not None and result.state == "up" and len(result.ports) == 2
        assert result.consent_timestamp is not None
        assert scanner.calls == [(LAN_IP, [22, 80])]
        # single use
        assert adapter.scan(LAN_IP, [22, 80], consent_token=req.consent_token) is None
        assert len(scanner.calls) == 1
        assert adapter.grant_consent(req.consent_token) is NmapConsentStatus.USED

    def test_consent_is_bound_to_target_and_ports(self):
        scanner = RecordingScanner()
        adapter = NmapAdapter(FakeDeviceRepo([_laptop(), _laptop("192.168.1.41", device_id="d2")]),
                              scanner=scanner)
        req = adapter.scan_request(LAN_IP, [22])
        adapter.grant_consent(req.consent_token)
        assert adapter.scan("192.168.1.41", [22], consent_token=req.consent_token) is None
        assert adapter.scan(LAN_IP, [22, 3389], consent_token=req.consent_token) is None
        assert scanner.calls == []
        assert adapter.scan(LAN_IP, [22], consent_token=req.consent_token) is not None

    def test_denied_and_expired_consent(self):
        adapter = NmapAdapter(FakeDeviceRepo([_laptop()]), scanner=RecordingScanner(), consent_ttl_s=60)
        denied = adapter.scan_request(LAN_IP, [22])
        assert adapter.deny_consent(denied.consent_token) is NmapConsentStatus.DENIED
        assert adapter.grant_consent(denied.consent_token) is NmapConsentStatus.DENIED
        assert adapter.scan(LAN_IP, [22], consent_token=denied.consent_token) is None

        late = adapter.scan_request(LAN_IP, [22])
        late.requested_at = time.time() - 120
        assert adapter.grant_consent(late.consent_token) is NmapConsentStatus.EXPIRED

    def test_approval_that_expires_before_the_scan_is_refused(self):
        scanner = RecordingScanner()
        adapter = NmapAdapter(FakeDeviceRepo([_laptop()]), scanner=scanner, consent_ttl_s=60)
        req = adapter.scan_request(LAN_IP, [22])
        adapter.grant_consent(req.consent_token)
        req.requested_at = time.time() - 120
        assert adapter.scan(LAN_IP, [22], consent_token=req.consent_token) is None
        assert scanner.calls == []

    def test_tokens_are_unguessable(self):
        adapter = NmapAdapter(FakeDeviceRepo())
        a = adapter.request_consent(LAN_IP, "22", "x").consent_token
        b = adapter.request_consent(LAN_IP, "22", "x").consent_token
        assert a != b and len(a) >= 24
        assert adapter.grant_consent("nmap-consent-0") is NmapConsentStatus.DENIED


class TestScanGuards:
    def test_public_target_is_refused_before_consent_is_even_recorded(self):
        adapter = NmapAdapter(FakeDeviceRepo(), scanner=RecordingScanner())
        assert adapter.scan_request("8.8.8.8", [53]) is None

    def test_public_target_is_refused_even_with_an_approved_token(self):
        scanner = RecordingScanner()
        adapter = NmapAdapter(FakeDeviceRepo(), scanner=scanner)
        req = adapter.request_consent("8.8.8.8", "53", "forged")
        adapter.grant_consent(req.consent_token)
        assert adapter.scan("8.8.8.8", [53], consent_token=req.consent_token) is None
        assert scanner.calls == []

    def test_fragile_flag_or_trust_blocks_scans_even_with_consent(self):
        scanner = RecordingScanner()
        for device in (_laptop(fragile=True), _laptop(trust=TrustState.FRAGILE)):
            adapter = NmapAdapter(FakeDeviceRepo([device]), scanner=scanner)
            assert adapter.scan_request(LAN_IP, [22]) is None
            req = adapter.request_consent(LAN_IP, "22", "forced")
            adapter.grant_consent(req.consent_token)
            assert adapter.scan(LAN_IP, [22], consent_token=req.consent_token) is None
        assert scanner.calls == []

    def test_classifier_blocks_a_scan_sensitive_device_not_yet_flagged(self):
        """Regression: the injected FragileClassifier was never consulted."""
        scanner = RecordingScanner()
        camera = _laptop(hostname="garden-camera", vendor="Hikvision")
        adapter = NmapAdapter(FakeDeviceRepo([camera]), scanner=scanner)
        assert adapter.scan_request(LAN_IP, [22]) is None
        req = adapter.request_consent(LAN_IP, "22", "forced")
        adapter.grant_consent(req.consent_token)
        assert adapter.scan(LAN_IP, [22], consent_token=req.consent_token) is None
        assert scanner.calls == []

    def test_an_undiscovered_address_is_refused(self):
        """Fragility cannot be judged for a host the appliance has never seen."""
        scanner = RecordingScanner()
        adapter = NmapAdapter(FakeDeviceRepo([_laptop()]), scanner=scanner)
        assert adapter.scan_request("192.168.1.99", [22]) is None
        req = adapter.request_consent("192.168.1.99", "22", "forced")
        adapter.grant_consent(req.consent_token)
        assert adapter.scan("192.168.1.99", [22], consent_token=req.consent_token) is None
        assert scanner.calls == []

    def test_expired_requests_are_forgotten(self, monkeypatch):
        adapter = NmapAdapter(FakeDeviceRepo([_laptop()]), consent_ttl_s=10)
        clock = [1000.0]
        monkeypatch.setattr("sentrypi.services.nmap.time.time", lambda: clock[0])
        for _ in range(5):
            adapter.scan_request(LAN_IP, [22])
        clock[0] += 60
        adapter.scan_request(LAN_IP, [22])
        assert len(adapter._requests) == 1

    def test_fragile_guard_works_with_a_repo_without_get_by_ip(self):
        """The real DeviceRepo has no get_by_ip; the guard must still find the device."""

        class ListOnlyRepo:
            def __init__(self, devices):
                self._devices = devices

            def list(self, limit=2000):
                return self._devices[:limit]

        adapter = NmapAdapter(ListOnlyRepo([_laptop(fragile=True)]), scanner=RecordingScanner())
        assert adapter.scan_request(LAN_IP, [22]) is None

    def test_invalid_port_lists(self):
        adapter = NmapAdapter(FakeDeviceRepo())
        assert adapter._validate_ports([]) is False
        assert adapter._validate_ports(list(range(1, 2000))) is False
        assert adapter.scan_request(LAN_IP, [0]) is None

    def test_scanner_failure_or_empty_result_is_contained(self):
        def boom(ip, ports):
            raise RuntimeError("nmap crashed")

        for scanner in (boom, lambda ip, ports: None):
            adapter = NmapAdapter(FakeDeviceRepo([_laptop()]), scanner=scanner)
            req = adapter.scan_request(LAN_IP, [22])
            adapter.grant_consent(req.consent_token)
            assert adapter.scan(LAN_IP, [22], consent_token=req.consent_token) is None


class TestEmission:
    def test_open_ports_become_a_scan_detection_for_the_device(self):
        pipeline = RecordingPipeline()
        adapter = NmapAdapter(FakeDeviceRepo([_laptop()]), pipeline=pipeline, scanner=RecordingScanner())
        req = adapter.scan_request(LAN_IP, [22, 80])
        adapter.grant_consent(req.consent_token)
        adapter.scan(LAN_IP, [22, 80], consent_token=req.consent_token)
        assert len(pipeline.submitted) == 1
        alert = pipeline.submitted[0].alert
        assert alert.source == "scan" and alert.device_id == "dev-lap"
        assert alert.severity.value == "low"  # 2 open ports
        assert alert.evidence["sensor"] == "nmap" and len(alert.evidence["ports"]) == 2
        assert pipeline.submitted[0].dedup_key == f"nmap|{LAN_IP}|22,80"

    def test_no_open_ports_means_no_alert(self):
        pipeline = RecordingPipeline()
        adapter = NmapAdapter(FakeDeviceRepo([_laptop()]), pipeline=pipeline,
                              scanner=RecordingScanner({"state": "up", "ports": []}))
        req = adapter.scan_request(LAN_IP, [22])
        adapter.grant_consent(req.consent_token)
        assert adapter.scan(LAN_IP, [22], consent_token=req.consent_token) is not None
        assert pipeline.submitted == []

    def test_severity_scales_with_open_ports(self):
        sev = NmapAdapter._severity_for
        assert [sev(n).value for n in (1, 2, 5, 10)] == ["info", "low", "medium", "high"]

    def test_detection_is_accepted_by_the_real_pipeline(self, repos):
        from sentrypi.core.events import EventBus
        from sentrypi.services.alerts.pipeline import AlertPipeline

        pipeline = AlertPipeline(alerts=repos.alerts, devices=repos.devices, bus=EventBus())
        adapter = NmapAdapter(FakeDeviceRepo([_laptop()]), pipeline=pipeline, scanner=RecordingScanner())
        req = adapter.scan_request(LAN_IP, [22, 80])
        adapter.grant_consent(req.consent_token)
        adapter.scan(LAN_IP, [22, 80], consent_token=req.consent_token)
        stored = repos.alerts.list(limit=5)
        assert len(stored) == 1 and stored[0].source == "scan"
