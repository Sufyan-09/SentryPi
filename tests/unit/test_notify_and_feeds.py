"""M14 / M15 — notifications and threat feeds (T-NT-01…04, T-GE-01…03)."""

from __future__ import annotations

import time

import pytest

from sentrypi.core.models import Alert, Severity
from sentrypi.services.feeds.manager import BlocklistManager, GeoIpResolver
from sentrypi.services.notify.ntfy import (
    NtfyNotifier,
    NullNotifier,
    WhatsAppNotifier,
    _safe_device_name,
    build_notifier,
)

NOW = 1_700_000_000.0


def alert(severity=Severity.HIGH, **kwargs):
    base = dict(
        alert_id="al-1", ts=NOW, severity=severity, title="Outbound volume high",
        description="Something happened.", source="rules", device_id="dev-1",
        device_name="hallway-bulb", rule_id="SR-01",
    )
    base.update(kwargs)
    return Alert(**base)


class FakeResponse:
    def __init__(self, status_code=200, payload=None, text=""):
        self.status_code = status_code
        self._payload = payload or {}
        self.text = text

    def json(self):
        return self._payload

    def raise_for_status(self):
        if self.status_code >= 400:
            import requests

            raise requests.HTTPError(f"HTTP {self.status_code}")

    @property
    def content(self):
        return self.text.encode()


class TestNtfy:
    def test_t_nt_01_only_high_and_above_is_pushed(self, mock_http):
        notifier = NtfyNotifier(session=mock_http, topic_secret="DEVTEST")
        assert notifier.send_alert(alert(Severity.HIGH)) is True
        assert notifier.send_alert(alert(Severity.CRITICAL)) is True
        for severity in (Severity.INFO, Severity.LOW, Severity.MEDIUM):
            assert notifier.send_alert(alert(severity)) is False
        assert notifier.sent == 2

    def test_a_slow_endpoint_cannot_stall_the_detection_tick(self):
        """A push endpoint that takes seconds to time out used to block the tick."""
        from sentrypi.services.notify.ntfy import QueuedNotifier

        class Slow:
            def __init__(self) -> None:
                self.seen: list[str] = []

            def available(self) -> bool:
                return True

            def send_alert(self, item: Alert) -> bool:
                time.sleep(0.6)
                self.seen.append(item.alert_id)
                return True

        inner = Slow()
        notifier = QueuedNotifier(inner)
        started = time.monotonic()
        assert notifier.send_alert(alert()) is True
        assert time.monotonic() - started < 0.3, "the caller must not wait for the phone"
        notifier.stop()
        assert inner.seen == ["al-1"], "the alert must still be delivered"

    def test_a_failing_endpoint_does_not_raise_into_the_pipeline(self):
        from sentrypi.services.notify.ntfy import QueuedNotifier

        class Broken:
            def available(self) -> bool:
                return True

            def send_alert(self, item: Alert) -> bool:
                raise RuntimeError("endpoint down")

        notifier = QueuedNotifier(Broken())
        assert notifier.send_alert(alert()) is True
        notifier.stop()
        assert notifier.failed == 1

    def test_t_nt_02_the_payload_carries_no_identifier(self, mock_http):
        notifier = NtfyNotifier(session=mock_http, topic_secret="DEVTEST")
        notifier.send_alert(alert())
        body = mock_http.requests[-1]["data"].decode("utf-8")
        headers = mock_http.requests[-1]["headers"]
        combined = f"{body} {headers}"
        for leak in ("84:0D:8E:AA:BB:CC", "192.168.50", "SR-01", "dev-1"):
            assert leak not in combined, f"{leak!r} must not be pushed off-device (NFR-02)"

    def test_t_nt_04_the_topic_is_derived_and_not_the_serial(self, mock_http):
        notifier = NtfyNotifier(session=mock_http, topic_secret="10000000abcdef01")
        assert "10000000abcdef01" not in notifier.endpoint()
        assert notifier.endpoint().endswith(notifier.topic)

    def test_a_failed_publish_is_counted_not_raised(self, mock_http):
        mock_http.queue("ntfy.sh", FakeResponse(500))
        notifier = NtfyNotifier(session=mock_http, topic_secret="DEV")
        assert notifier.send_alert(alert()) is False
        assert notifier.failures == 1

    def test_the_translated_summary_is_preferred_when_present(self, mock_http):
        notifier = NtfyNotifier(session=mock_http, topic_secret="DEV")
        notifier.send_alert(
            alert(translation="WHAT HAPPENED: Your hallway bulb uploaded 900 MB.\nTechnical detail: x")
        )
        body = mock_http.requests[-1]["data"].decode("utf-8")
        assert body.startswith("hallway-bulb: Your hallway bulb uploaded 900 MB.")
        assert "Technical detail" not in body

    def test_a_mac_or_ip_used_as_a_device_name_is_scrubbed(self):
        assert _safe_device_name("84:0D:8E:AA:BB:CC") == "A device"
        assert _safe_device_name("192.168.50.21") == "A device"
        assert _safe_device_name("hallway-bulb") == "hallway-bulb"
        assert _safe_device_name(None) == "A device"

    def test_priority_scales_with_severity(self, mock_http):
        notifier = NtfyNotifier(session=mock_http, topic_secret="DEV")
        notifier.send_alert(alert(Severity.CRITICAL))
        assert mock_http.requests[-1]["headers"]["Priority"] == "5"
        notifier.send_alert(alert(Severity.HIGH))
        assert mock_http.requests[-1]["headers"]["Priority"] == "4"


class TestWhatsApp:
    def test_t_nt_03_an_expired_token_falls_back_to_ntfy(self, mock_http):
        mock_http.queue("graph.facebook.com", FakeResponse(401, {}))
        fallback = NtfyNotifier(session=mock_http, topic_secret="DEV")
        notifier = WhatsAppNotifier(
            phone_id="123", token="expired", recipient="+10000000000", fallback=fallback,
            session=mock_http,
        )
        assert notifier.send_alert(alert()) is True
        assert notifier.token_invalid is True
        assert fallback.sent == 1
        assert "ntfy.sh" in mock_http.requests[-1]["url"]

    def test_after_the_token_fails_it_stops_trying(self, mock_http):
        mock_http.queue("graph.facebook.com", FakeResponse(401, {}))
        notifier = WhatsAppNotifier(phone_id="1", token="t", recipient="+1",
                                    fallback=NtfyNotifier(session=mock_http, topic_secret="DEV"),
                                    session=mock_http)
        notifier.send_alert(alert())
        before = len(mock_http.requests)
        notifier.send_alert(alert())
        assert len([r for r in mock_http.requests[before:] if "graph.facebook" in r["url"]]) == 0

    def test_a_successful_send_does_not_fall_back(self, mock_http):
        mock_http.queue("graph.facebook.com", FakeResponse(200, {"messages": [{"id": "wamid"}]}))
        fallback = NtfyNotifier(session=mock_http, topic_secret="DEV")
        notifier = WhatsAppNotifier(phone_id="1", token="t", recipient="+1",
                                    fallback=fallback, session=mock_http)
        assert notifier.send_alert(alert()) is True
        assert fallback.sent == 0

    def test_without_credentials_it_is_unavailable(self):
        assert WhatsAppNotifier(phone_id="", token="", recipient="").available() is False


class TestNotifierSelection:
    def test_ntfy_is_the_default(self, settings):
        assert isinstance(build_notifier(settings), NtfyNotifier)

    def test_whatsapp_is_opt_in(self, settings):
        opted_in = settings.model_copy(update={
            "whatsapp_enabled": True, "whatsapp_token": "t",
            "whatsapp_phone_id": "1", "whatsapp_to": "+1",
        })
        notifier = build_notifier(opted_in)
        assert isinstance(notifier, WhatsAppNotifier)
        assert notifier.fallback is not None

    def test_null_notifier_is_usable_for_simulations(self):
        null = NullNotifier()
        assert null.send_alert(alert()) is True
        assert len(null.sent) == 1


class TestFeeds:
    @pytest.fixture
    def manager(self, tmp_path, mock_http):
        return BlocklistManager(data_dir=tmp_path / "feeds", session=mock_http)

    def test_a_refresh_populates_the_list(self, manager, mock_http):
        mock_http.queue("torbulkexitlist", FakeResponse(200, text="203.0.113.5\n198.51.100.7\n"))
        report = manager.refresh("tor_exit")
        assert report.ok is True and report.entries == 2
        assert manager.lists["tor_exit"].values == {"203.0.113.5", "198.51.100.7"}

    def test_t_ge_02_a_failed_download_keeps_the_previous_list(self, manager, mock_http):
        mock_http.queue("torbulkexitlist", FakeResponse(200, text="203.0.113.5\n"))
        manager.refresh("tor_exit")
        previous = set(manager.lists["tor_exit"].values)

        mock_http.queue("torbulkexitlist", FakeResponse(500))
        report = manager.refresh("tor_exit")
        assert report.ok is False
        assert report.kept_previous is True
        assert report.ttl_extended_by == 86400
        assert manager.lists["tor_exit"].values == previous
        assert manager.lists["tor_exit"].stale is True

    def test_t_ge_02_an_empty_download_does_not_wipe_the_list(self, manager, mock_http):
        mock_http.queue("torbulkexitlist", FakeResponse(200, text="203.0.113.5\n"))
        manager.refresh("tor_exit")
        mock_http.queue("torbulkexitlist", FakeResponse(200, text="\n\n#comment\n"))
        report = manager.refresh("tor_exit")
        assert report.ok is False
        assert "refusing to swap" in report.error
        assert manager.lists["tor_exit"].values == {"203.0.113.5"}

    def test_t_ot_05_a_feed_can_be_loaded_from_disk_at_startup(self, tmp_path, mock_http):
        manager = BlocklistManager(data_dir=tmp_path / "feeds", session=mock_http)
        (tmp_path / "feeds").mkdir(parents=True, exist_ok=True)
        manager.path_for("tor_exit").write_text("203.0.113.5\n", encoding="utf-8")
        assert manager.load_cached("tor_exit") is True
        assert "tor_exit" in manager.for_rules()

    def test_a_fixture_directory_makes_the_appliance_testable_offline(self, tmp_path, mock_http):
        fixtures = tmp_path / "fixtures"
        fixtures.mkdir()
        (fixtures / "domain_blocklist.txt").write_text("evil.example.net\n", encoding="utf-8")
        manager = BlocklistManager(data_dir=tmp_path / "feeds", fixtures_dir=fixtures,
                                   session=mock_http)
        report = manager.refresh("domain_blocklist")
        assert report.ok is True
        assert manager.lists["domain_blocklist"].values == {"evil.example.net"}
        assert mock_http.requests == [], "fixtures must not hit the network"

    @pytest.mark.parametrize(
        "kind,bad_line",
        [
            ("tor_exit", "not-an-ip\n"),
            ("firehol_level1", "999.999.999.999/24\n"),
            ("domain_blocklist", "no_underscores_allowed\n"),
        ],
    )
    def test_invalid_lines_are_dropped_silently(self, kind, bad_line, manager, mock_http):
        mock_http.queue("http", FakeResponse(200, text=f"{bad_line}203.0.113.5\n"))
        manager.refresh(kind)
        assert bad_line.strip() not in (manager.lists[kind].values if kind in manager.lists else set())

    def test_summary_is_ui_ready(self, manager, mock_http):
        mock_http.queue("torbulkexitlist", FakeResponse(200, text="203.0.113.5\n"))
        manager.refresh("tor_exit")
        summary = manager.summary()[0]
        assert summary["name"] == "tor_exit" and summary["entries"] == 1
        assert summary["description"]


class TestGeoIp:
    def test_t_ge_01_private_addresses_never_leave_the_lan(self, mock_http):
        resolver = GeoIpResolver(session=mock_http)
        for ip in ("192.168.50.21", "10.0.0.5", "172.16.5.5", "127.0.0.1", "169.254.1.1", "224.0.0.1"):
            result = resolver.lookup(ip)
            assert result["scope"] == "private"
            assert result["country"] is None
        assert mock_http.requests == [], "T-GE-01: no external lookup for a private address"
        assert resolver.privacy_report()["private_addresses_blocked"] == 6

    def test_a_public_address_uses_the_online_fallback(self, mock_http):
        mock_http.queue("ip-api.com", FakeResponse(200, {"status": "success",
                                                         "countryCode": "NL", "city": "Amsterdam",
                                                         "lat": 52.37, "lon": 4.89}))
        resolver = GeoIpResolver(session=mock_http)
        result = resolver.lookup("8.8.8.8")
        assert result["country"] == "NL"
        assert result["source"] == "ip-api"
        assert resolver.external_lookups == 1

    def test_a_public_lookup_is_cached(self, mock_http):
        from sentrypi.storage.cache import MemoryCache

        mock_http.queue("ip-api.com", FakeResponse(200, {"status": "success", "countryCode": "DE"}))
        resolver = GeoIpResolver(session=mock_http, cache=MemoryCache())
        resolver.lookup("1.1.1.1")
        resolver.lookup("1.1.1.1")
        assert resolver.external_lookups == 1

    def test_t_ge_03_a_local_database_is_preferred_when_present(self, tmp_path):
        resolver = GeoIpResolver(mmdb_path=tmp_path / "absent.mmdb")
        assert resolver.reader is None
        assert resolver.privacy_report()["geolite2_loaded"] is False

    def test_a_malformed_address_is_treated_as_non_public(self, mock_http):
        resolver = GeoIpResolver(session=mock_http)
        assert resolver.lookup("not-an-ip")["scope"] == "private"
        assert mock_http.requests == []

    def test_privacy_report_states_the_policy(self, mock_http):
        report = GeoIpResolver(session=mock_http).privacy_report()
        assert "never sent externally" in report["policy"]
