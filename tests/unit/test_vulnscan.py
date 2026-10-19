"""M06 — vulnerability scanning and the CVE cache (T-VS-01…T-VS-06)."""

from __future__ import annotations

import pytest

from sentrypi.core.models import Device, DeviceClass, Severity, TrustState
from sentrypi.services.vulnscan.scanner import (
    RETAINED_FIELDS,
    CredentialTester,
    CveCacheStub,
    CveClient,
    VulnerabilityScanner,
    _severity_from_cvss,
)
from sentrypi.storage.cache import MemoryCache

NOW = 1_700_000_000.0

NVD_PAYLOAD = {
    "vulnerabilities": [
        {
            "cve": {
                "id": "CVE-2023-0001",
                "published": "2023-01-01T00:00:00.000",
                "descriptions": [{"lang": "en", "value": "A" * 2000}],
                "metrics": {
                    "cvssMetricV31": [
                        {"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}
                    ]
                },
            }
        }
    ]
}


def device(**kwargs) -> Device:
    base = dict(
        device_id="dev-1", mac="AC:84:C6:01:02:03", ip="192.168.50.41",
        hostname="front-door-camera", device_class=DeviceClass.CAMERA,
        trust=TrustState.VERIFIED, fragile=False,
    )
    base.update(kwargs)
    return Device(**base)


@pytest.fixture
def scanner(hal, repos, mock_http):
    mock_http.queue("nvd.nist.gov", type(mock_http.default)(200, NVD_PAYLOAD))
    return VulnerabilityScanner(
        hal.scanner,
        cve_client=CveClient(cache=MemoryCache(), session=mock_http),
        cve_repo=repos.cve,
    )


class TestFragileGuard:
    def test_t_vs_01_a_fragile_device_is_never_scanned(self, scanner, hal):
        report = scanner.scan_device(device(fragile=True, fragile_reason="medical device"))
        assert report.scanned is False
        assert "medical device" in report.skipped_reason
        assert hal.scanner.calls == [], "the scan primitive must not be invoked at all"

    def test_the_guard_is_in_the_scanner_not_only_the_scheduler(self, scanner, hal):
        """A future caller must not be able to bypass the check by calling directly."""
        scanner.scan_device(device(fragile=True))
        assert hal.scanner.calls == []

    def test_a_device_without_an_address_is_skipped(self, scanner, hal):
        report = scanner.scan_device(device(ip=None))
        assert report.scanned is False and report.skipped_reason == "no IP address"
        assert hal.scanner.calls == []

    def test_a_scannable_device_is_scanned(self, scanner, hal):
        report = scanner.scan_device(device())
        assert report.scanned is True
        assert hal.scanner.calls == ["192.168.50.41"]
        assert {p["port"] for p in report.ports} == {80, 443, 23}

    def test_a_scanner_failure_is_reported_not_raised(self, scanner, settings):
        from sentrypi.hal.mock import Faults, MockScanner

        scanner.scanner = MockScanner(Faults(["scan.timeout"]))
        report = scanner.scan_device(device())
        assert report.scanned is False
        assert "timed out" in report.skipped_reason


class TestCveClient:
    def test_t_vs_02_only_the_eight_retained_fields_survive(self, scanner):
        findings = scanner.cve.lookup("lighttpd", "1.4.59")
        assert findings, "the canned NVD payload should produce a finding"
        assert set(findings[0].to_dict()) == set(RETAINED_FIELDS)
        assert "descriptions" not in findings[0].to_dict()

    def test_long_summaries_are_truncated(self, scanner):
        findings = scanner.cve.lookup("lighttpd", "1.4.59")
        assert len(findings[0].summary) <= 600

    def test_t_vs_03_no_identifier_appears_in_the_outbound_request(self, scanner, mock_http):
        scanner.cve.lookup("lighttpd", "1.4.59")
        recorded = mock_http.text_of()
        for leak in ("192.168.50.41", "AC:84:C6:01:02:03", "front-door-camera", "device_id"):
            assert leak not in recorded, f"{leak!r} must never leave the LAN (NFR-02)"
        assert "lighttpd 1.4.59" in recorded

    def test_t_vs_04_a_failed_lookup_extends_the_ttl_and_records_the_error(self, mock_http):
        mock_http.queue("nvd.nist.gov", type(mock_http.default)(503, {}))
        cache = MemoryCache()
        client = CveClient(cache=cache, session=mock_http)
        assert client.lookup("lighttpd", "1.4.59") == []
        assert client.last_error
        assert client.stats()["ttl_extensions"] == 1

    def test_t_vs_05_the_cache_holds_results_for_seven_days(self, scanner):
        scanner.cve.lookup("lighttpd", "1.4.59")
        key = scanner.cve.cache_key("lighttpd", "1.4.59")
        entry = scanner.cve.cache._data[key]  # noqa: SLF001 - asserting the TTL is the point
        assert entry[1] - NOW > 6 * 86400

    def test_a_cached_lookup_does_not_hit_the_network(self, scanner, mock_http):
        scanner.cve.lookup("lighttpd", "1.4.59")
        before = len(mock_http.requests)
        scanner.cve.lookup("lighttpd", "1.4.59")
        assert len(mock_http.requests) == before
        assert scanner.cve.stats()["cache_hits"] == 1

    def test_a_failed_lookup_is_not_cached_as_no_vulnerabilities(self, mock_http):
        mock_http.queue("nvd.nist.gov", type(mock_http.default)(503, {}))
        cache = MemoryCache()
        client = CveClient(cache=cache, session=mock_http)

        assert client.lookup("lighttpd", "1.4.59") == []
        assert client.last_error
        assert cache.get(client.cache_key("lighttpd", "1.4.59")) is None, (
            "an NVD outage must not be remembered as a clean device"
        )

    def test_missing_product_or_version_makes_no_request(self, scanner, mock_http):
        assert scanner.cve.lookup("", "1.0") == []
        assert scanner.cve.lookup("lighttpd", "") == []
        assert mock_http.requests == []

    def test_shodan_is_opt_in_and_documented_as_a_trade_off(self, mock_http):
        """InternetDB answers by IP, so using it means the public IP leaves the LAN."""
        mock_http.queue("internetdb", type(mock_http.default)(200, {"ports": [80]}))
        client = CveClient(session=mock_http)
        assert client.shodan_internetdb("203.0.113.10") == {"ports": [80]}
        assert "internetdb.shodan.io" in mock_http.requests[0]["url"]


class TestSeverityMapping:
    @pytest.mark.parametrize(
        "score,expected",
        [(9.8, Severity.CRITICAL), (7.5, Severity.HIGH), (5.0, Severity.MEDIUM), (2.0, Severity.LOW)],
    )
    def test_cvss_maps_to_the_severity_ladder(self, score, expected):
        assert _severity_from_cvss("unknown", score) is expected

    def test_falls_back_to_the_word_when_there_is_no_score(self):
        assert _severity_from_cvss("critical", None) is Severity.CRITICAL
        assert _severity_from_cvss("unknown", None) is Severity.MEDIUM


class TestDetections:
    def test_findings_become_alerts_with_the_right_severity(self, scanner):
        report = scanner.scan_device(device())
        detections = scanner.detections_for(report, device(), now=NOW)
        assert detections
        assert detections[0].alert.severity is Severity.CRITICAL
        assert detections[0].alert.rule_id == "SCAN-01"
        assert detections[0].alert.evidence["cve_id"] == "CVE-2023-0001"

    def test_the_same_finding_twice_deduplicates(self, scanner):
        report = scanner.scan_device(device())
        first = scanner.detections_for(report, device(), now=NOW)
        second = scanner.detections_for(report, device(), now=NOW)
        assert first[0].dedup_key == second[0].dedup_key

    def test_findings_are_persisted_with_the_device(self, scanner, repos):
        device_obj = repos.devices.ensure("AC:84:C6:01:02:03")
        report = scanner.scan_device(device(device_id=device_obj.device_id))
        scanner.detections_for(report, device_obj, now=NOW)
        rows = repos.cve.for_device(device_obj.device_id)
        assert rows and rows[0]["cve_id"] == "CVE-2023-0001"


class TestCredentials:
    def test_t_vs_06_only_stated_ports_are_probed(self):
        tester = CredentialTester()
        candidates = tester.candidates(
            [
                {"port": 23, "service": "telnet"},
                {"port": 443, "service": "https"},
                {"port": 8080, "service": "http-proxy"},
            ]
        )
        ports = {port for port, _user, _label in candidates}
        assert ports == {23, 8080}

    def test_the_credential_list_is_curated_not_generated(self):
        tester = CredentialTester()
        assert all(":" in label for _port, _user, label in tester.candidates([{"port": 23}]))

    def test_credential_probing_is_recorded_for_the_owner(self, scanner, repos):
        device_obj = repos.devices.ensure("AC:84:C6:01:02:03")
        report = scanner.scan_device(device(device_id=device_obj.device_id))
        assert report.credentials
        scanner.detections_for(report, device_obj, now=NOW)
        stored = repos.cve.credentials_for_device(device_obj.device_id)
        assert stored, "the owner must be able to see exactly what was tried"
        assert {row["status"] for row in stored} == {"candidate_pair"}, (
            "no login is attempted, so nothing may be reported as a working default"
        )

    def test_a_fragile_device_gets_no_credential_attempts(self, scanner, repos):
        device_obj = repos.devices.ensure("70:B3:D5:11:22:33")
        repos.devices.set_trust(device_obj.device_id, TrustState.FRAGILE, fragile=True,
                                reason="medical")
        fragile = repos.devices.get(device_obj.device_id)
        scanner.scan_device(fragile)
        assert repos.cve.credentials_for_device(device_obj.device_id) == []


class TestScheduler:
    def test_the_scan_runs_once_per_night_at_two(self, scanner):
        from datetime import datetime

        from sentrypi.services.vulnscan.scanner import ScanScheduler

        scheduler = ScanScheduler(scanner)
        two_am = datetime(2023, 11, 15, 2, 5).timestamp()
        noon = datetime(2023, 11, 15, 12, 0).timestamp()
        assert scheduler.due(two_am) is True
        assert scheduler.due(two_am) is False, "a second call on the same night must not rescan"
        assert scheduler.due(noon) is False


def test_cve_cache_stub_exists_for_offline_tests():
    stub = CveCacheStub()
    stub.set("cve:a:1", [{"cve_id": "CVE-1"}])
    assert stub.get("cve:a:1")[0]["cve_id"] == "CVE-1"
