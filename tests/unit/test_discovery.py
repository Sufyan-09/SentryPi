"""M05 — discovery and the onboarding policy (T-DS-01…T-DS-06)."""

from __future__ import annotations

import pytest

from sentrypi.core.models import Device, DeviceClass, TrustState
from sentrypi.hal.interfaces import ServiceAnnouncement
from sentrypi.services.discovery.registry import (
    OWNER_FRAGILE,
    OWNER_NOT_FRAGILE,
    DiscoveryService,
    FragileClassifier,
    GracePolicy,
    OuiDb,
)

NOW = 1_700_000_000.0
HOUR = 3600.0


@pytest.fixture
def service(repos):
    return DiscoveryService(repos.devices, oui_db=OuiDb())


def make_device(first_seen: float, trust=TrustState.NEW, **kwargs) -> Device:
    return Device(device_id="dev-1", mac="B8:27:EB:11:22:33", first_seen=first_seen,
                  last_seen=first_seen, trust=trust, **kwargs)


class TestOui:
    def test_t_ds_01_raspberry_pi_prefix_resolves(self):
        assert OuiDb().lookup("B8:27:EB:00:00:01") == "Raspberry Pi Foundation"

    def test_common_home_vendors_resolve(self):
        db = OuiDb()
        assert db.lookup("84:0D:8E:AA:BB:CC") == "Espressif Inc."
        assert db.lookup("AC:84:C6:01:02:03") == "TP-LINK TECHNOLOGIES"

    def test_unknown_prefix_returns_none_rather_than_guessing(self):
        assert OuiDb().lookup("02:00:00:00:00:01") is None

    def test_a_registry_dump_overrides_the_seed(self, tmp_path):
        registry = tmp_path / "oui.txt"
        registry.write_text(
            "84-0D-8E   (hex)\t\tExample Industries\n"
            "00-11-22   (hex)\t\tAnother Vendor\n",
            encoding="utf-8",
        )
        db = OuiDb(registry)
        assert db.lookup("84:0D:8E:00:00:01") == "Example Industries"
        assert db.lookup("00:11:22:00:00:01") == "Another Vendor"

    def test_a_missing_registry_file_is_not_an_error(self, tmp_path, caplog):
        db = OuiDb(tmp_path / "absent.txt")
        assert db.size() >= 10


class TestGracePolicy:
    def test_t_ds_04_inside_the_listen_window_the_device_is_new(self):
        policy = GracePolicy()
        assert policy.state_for(make_device(NOW - 1 * HOUR), NOW) is TrustState.NEW
        assert policy.is_inside_grace(make_device(NOW - 1 * HOUR), NOW) is True

    def test_t_ds_04_between_24_and_72_hours_the_device_is_unknown(self):
        policy = GracePolicy()
        assert policy.state_for(make_device(NOW - 25 * HOUR), NOW) is TrustState.UNKNOWN
        assert policy.state_for(make_device(NOW - 71 * HOUR), NOW) is TrustState.UNKNOWN
        assert policy.is_inside_grace(make_device(NOW - 25 * HOUR), NOW) is False

    def test_t_ds_04_after_72_hours_an_unreviewed_device_defaults_to_fragile(self):
        policy = GracePolicy()
        assert policy.state_for(make_device(NOW - 73 * HOUR), NOW) is TrustState.FRAGILE

    def test_an_owner_decision_is_never_downgraded(self):
        policy = GracePolicy()
        verified = make_device(NOW - 100 * HOUR, trust=TrustState.VERIFIED)
        assert policy.state_for(verified, NOW) is TrustState.VERIFIED
        ignored = make_device(NOW - 100 * HOUR, trust=TrustState.IGNORED)
        assert policy.state_for(ignored, NOW) is TrustState.IGNORED

    def test_describe_is_ui_ready(self):
        described = GracePolicy().describe(make_device(NOW - 30 * HOUR), NOW)
        assert described["state"] == "unknown"
        assert described["age_hours"] == pytest.approx(30.0, abs=0.01)
        assert set(described) >= {"listen_only_until_h", "review_closes_h", "defaults_fragile_h"}


class TestFragileClassifier:
    @pytest.mark.parametrize(
        "kwargs",
        [
            {"vendor": "Espressif Inc.", "hostname": None, "model": None,
             "device_class": DeviceClass.IOT},
            {"vendor": None, "hostname": "front-door-camera", "model": None,
             "device_class": DeviceClass.CAMERA},
            {"vendor": None, "hostname": "insulin-pump", "model": None,
             "device_class": DeviceClass.UNKNOWN},
            {"vendor": None, "hostname": "hp-laserjet", "model": None,
             "device_class": DeviceClass.PRINTER},
        ],
    )
    def test_scan_sensitive_devices_are_flagged_with_a_reason(self, kwargs):
        fragile, reason = FragileClassifier().classify(**kwargs)
        assert fragile is True
        assert reason, "every fragile decision must be explainable in the UI"

    def test_a_plain_laptop_is_scannable(self):
        fragile, reason = FragileClassifier().classify(
            vendor="Apple, Inc.", hostname="study-laptop", model=None,
            device_class=DeviceClass.COMPUTER,
        )
        assert fragile is False and reason == ""

    def test_an_existing_fragile_flag_is_respected(self):
        fragile, reason = FragileClassifier().classify(
            vendor="Apple, Inc.", hostname="laptop", model=None,
            device_class=DeviceClass.COMPUTER, trust=TrustState.FRAGILE,
        )
        assert fragile is True and "fragile" in reason

    def test_a_medical_service_names_the_reason(self):
        fragile, reason = FragileClassifier().classify(
            vendor=None, hostname=None, model=None, device_class=DeviceClass.UNKNOWN,
            services=["_medical-device._tcp"],
        )
        assert fragile is True and "medical-device" in reason


class TestDiscoveryService:
    def test_t_ds_05_a_new_device_is_recorded_and_announced(self, service):
        event = service.observe_frame("84:0D:8E:AA:BB:CC", "192.168.50.21", NOW)
        assert event is not None and event.kind == "device_new"
        device = service.devices.get_by_mac("84:0D:8E:AA:BB:CC")
        assert device.vendor == "Espressif Inc."
        assert device.trust is TrustState.NEW
        assert device.fragile is True, "an unrecognised IoT vendor defaults to fragile"

    def test_a_repeat_sighting_only_updates_last_seen(self, service):
        service.observe_frame("84:0D:8E:AA:BB:CC", "192.168.50.21", NOW)
        assert service.observe_frame("84:0D:8E:AA:BB:CC", "192.168.50.21", NOW + 60) is None
        device = service.devices.get_by_mac("84:0D:8E:AA:BB:CC")
        assert device.last_seen == NOW + 60

    def test_broadcast_and_invalid_addresses_are_ignored(self, service):
        for mac in ("FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00", "not-a-mac"):
            assert service.observe_frame(mac, None, NOW) is None
        assert service.devices.count() == 0

    def test_t_ds_02_mdns_enriches_a_device(self, service):
        service.observe_frame("B8:27:EB:11:22:33", "192.168.50.11", NOW)
        service.observe_announcement(
            ServiceAnnouncement(
                kind="mdns", mac="B8:27:EB:11:22:33", ip="192.168.50.11",
                hostname="living-room-tv", service="_airplay._tcp", model="TV-A",
            ),
            NOW,
        )
        device = service.devices.get_by_mac("B8:27:EB:11:22:33")
        assert device.hostname == "living-room-tv"
        assert "_airplay._tcp" in device.services
        assert device.display_name == "living-room-tv"
        assert any(e["kind"] == "announce" for e in service.devices.events(device.device_id))

    def test_t_ds_03_ssdp_model_is_stored(self, service):
        service.observe_announcement(
            ServiceAnnouncement(
                kind="ssdp", mac="AC:84:C6:01:02:03", ip="192.168.50.41",
                model="IP-Cam-3000", service="urn:schemas-upnp-org:device:Basic:1",
            ),
            NOW,
        )
        device = service.devices.get_by_mac("AC:84:C6:01:02:03")
        assert device.model == "IP-Cam-3000"

    def test_announcement_enriches_but_does_not_emit_device_new(self, service):
        """mDNS/SSDP announcements enrich device records (hostname, vendor, model,
        services) but never emit ``device_new``: a device is new when we first see
        its traffic, not when it advertises itself."""
        event = service.observe_announcement(
            ServiceAnnouncement(
                kind="mdns", mac="AC:84:C6:01:02:03", ip="192.168.50.41",
                hostname="new-cam", service="_http._tcp", model="IP-Cam-3000",
            ),
            NOW,
        )
        assert event is None, "announcements must not emit device_new"
        device = service.devices.get_by_mac("AC:84:C6:01:02:03")
        assert device.hostname == "new-cam"
        assert device.model == "IP-Cam-3000"
        assert "_http._tcp" in device.services

    def test_first_traffic_seen_emits_device_new(self, service):
        """The first frame from a MAC emits device_new even if an announcement
        already enriched the device record."""
        service.observe_announcement(
            ServiceAnnouncement(
                kind="mdns", mac="AC:84:C6:01:02:03", ip="192.168.50.41",
                hostname="new-cam", service="_http._tcp",
            ),
            NOW,
        )
        event = service.observe_frame("AC:84:C6:01:02:03", "192.168.50.41", NOW + 60)
        assert event is not None and event.kind == "device_new"
        # A repeat frame from the same MAC does not emit device_new again.
        assert service.observe_frame("AC:84:C6:01:02:03", "192.168.50.41", NOW + 120) is None

    def test_verified_device_does_not_emit_device_new(self, service):
        """An operator-reviewed (VERIFIED) device is known and never raises
        SR-05 / SR-21 on first traffic."""
        service.devices.upsert(
            Device(
                device_id="dev-known", mac="B8:27:EB:11:22:33", ip="192.168.50.11",
                hostname="living-room-tv", vendor="Samsung Electronics",
                device_class=DeviceClass.TV, trust=TrustState.VERIFIED,
                first_seen=NOW, last_seen=NOW,
            )
        )
        event = service.observe_frame("B8:27:EB:11:22:33", "192.168.50.11", NOW + 60)
        assert event is None, "a verified device must not emit device_new"

    def test_an_announcement_declaring_medical_use_flags_fragile(self, service):
        service.observe_announcement(
            ServiceAnnouncement(
                kind="mdns", mac="70:B3:D5:11:22:33", ip="192.168.50.61",
                hostname="infusion-pump", service="_http._tcp",
            ),
            NOW,
        )
        device = service.devices.get_by_mac("70:B3:D5:11:22:33")
        assert device.fragile is True
        assert "infusion" in (device.fragile_reason or "")

    def test_t_ds_06_apply_policy_promotes_unreviewed_devices(self, service):
        service.observe_frame("B8:27:EB:11:22:33", "192.168.50.11", NOW)
        assert service.apply_policy(NOW + 25 * HOUR) == []  # unknown, nothing to announce
        events = service.apply_policy(NOW + 73 * HOUR)
        assert [e.kind for e in events] == ["device_default_fragile"]
        device = service.devices.get_by_mac("B8:27:EB:11:22:33")
        assert device.trust is TrustState.FRAGILE and device.fragile is True

    def test_a_silent_verified_device_raises_an_event(self, service):
        service.observe_frame("B8:27:EB:11:22:33", "192.168.50.11", NOW)
        device = service.devices.get_by_mac("B8:27:EB:11:22:33")
        service.verify_device(device.device_id, trusted=True)
        service.apply_policy(NOW)
        events = service.apply_policy(NOW + 25 * HOUR)
        assert "device_silent" in [e.kind for e in events]

    def test_silence_while_nobody_was_watching_is_not_reported(self, service):
        service.observe_frame("B8:27:EB:11:22:33", "192.168.50.11", NOW)
        device = service.devices.get_by_mac("B8:27:EB:11:22:33")
        service.verify_device(device.device_id, trusted=True)
        # SentryPi was off for two days: it cannot know what the device did.
        assert service.apply_policy(NOW + 48 * HOUR) == []
        assert "device_silent" in [e.kind for e in service.apply_policy(NOW + 73 * HOUR)]

    def test_verification_ends_the_grace_period(self, service):
        service.observe_frame("3C:22:FB:44:55:66", "192.168.50.31", NOW)
        device = service.devices.get_by_mac("3C:22:FB:44:55:66")
        verified = service.verify_device(device.device_id, trusted=True)
        assert verified.trust is TrustState.VERIFIED
        assert verified.fragile is False, "a laptop is safe to scan"
        assert service.verification_queue(NOW + 100 * HOUR) == []

    def test_rejecting_a_device_moves_it_out_of_the_queue(self, service):
        service.observe_frame("3C:22:FB:44:55:66", "192.168.50.31", NOW)
        device = service.devices.get_by_mac("3C:22:FB:44:55:66")
        service.verify_device(device.device_id, trusted=False)
        assert service.devices.get(device.device_id).trust is TrustState.IGNORED
        assert service.verification_queue(NOW) == []

    def test_the_queue_lists_unreviewed_devices_with_their_age(self, service):
        service.observe_frame("3C:22:FB:44:55:66", "192.168.50.31", NOW)
        queue = service.verification_queue(NOW + 30 * HOUR)
        assert len(queue) == 1
        assert queue[0]["state"] == "unknown"
        assert queue[0]["age_hours"] == pytest.approx(30.0, abs=0.01)

    def test_classify_device_explains_a_scan_decision(self, service):
        service.observe_frame("70:B3:D5:11:22:33", "192.168.50.61", NOW)
        service.observe_announcement(
            ServiceAnnouncement(kind="mdns", mac="70:B3:D5:11:22:33", ip="192.168.50.61",
                                hostname="insulin-pump", service="_http._tcp"),
            NOW,
        )
        device = service.devices.get_by_mac("70:B3:D5:11:22:33")
        decision = service.classify_device(device.device_id, NOW)
        assert decision["fragile"] is True
        assert decision["fragile_reason"]


class TestOwnerEdits:
    """FR-04: the owner names a device and decides whether it may be scanned."""

    def _device(self, service, mac="AA:BB:CC:00:00:01", **fields):
        return service.devices.ensure(mac, ip="192.168.1.20", ts=NOW, **fields)

    def test_a_name_wins_over_the_hostname_and_survives_discovery(self, service):
        device = self._device(service, hostname="esp-1234")
        edited = service.edit_device(device.device_id, name="Kitchen plug", now=NOW)
        assert edited.display_name == "Kitchen plug"
        service.devices.ensure(device.mac, hostname="esp-9999", ts=NOW + 60)
        again = service.devices.get(device.device_id)
        assert again.name == "Kitchen plug" and again.hostname == "esp-9999"

    def test_clearing_the_name_falls_back_to_the_hostname(self, service):
        device = self._device(service, hostname="esp-1234")
        service.edit_device(device.device_id, name="Plug", now=NOW)
        assert service.edit_device(device.device_id, clear_name=True, now=NOW).display_name == "esp-1234"

    def test_labels_are_stored(self, service):
        device = self._device(service)
        assert service.edit_device(device.device_id, labels=["kitchen", "kids"]).labels == ["kitchen", "kids"]

    def test_marking_fragile_survives_verification(self, service):
        device = self._device(service, hostname="laptop")
        service.edit_device(device.device_id, fragile=True, now=NOW)
        verified = service.verify_device(device.device_id, trusted=True)
        stored = service.devices.get(device.device_id)
        assert verified.trust is TrustState.VERIFIED
        assert stored.fragile is True and stored.fragile_reason == OWNER_FRAGILE

    def test_clearing_fragile_survives_verification(self, service):
        device = self._device(service, device_class=DeviceClass.CAMERA)
        service.edit_device(device.device_id, fragile=False, now=NOW)
        service.verify_device(device.device_id, trusted=True)
        stored = service.devices.get(device.device_id)
        assert stored.fragile is False and stored.fragile_reason == OWNER_NOT_FRAGILE

    def test_the_72_hour_default_does_not_overrule_the_owner(self, service):
        device = self._device(service)
        service.edit_device(device.device_id, fragile=False, now=NOW)
        events = service.apply_policy(NOW + 73 * HOUR)
        stored = service.devices.get(device.device_id)
        assert stored.trust is TrustState.FRAGILE
        assert stored.fragile is False
        assert not [e for e in events if e.kind == "device_default_fragile"]

    def test_every_change_is_written_to_the_device_history(self, service):
        device = self._device(service)
        service.edit_device(device.device_id, name="Cam", fragile=True, now=NOW)
        history = service.devices.events(device.device_id)
        assert history[0]["kind"] == "owner_edit"
        assert "named 'Cam'" in history[0]["detail"] and "marked fragile" in history[0]["detail"]

    def test_an_edit_that_changes_nothing_writes_no_history(self, service):
        device = self._device(service)
        service.edit_device(device.device_id, labels=[], now=NOW)
        assert service.devices.events(device.device_id) == []

    def test_an_unknown_device_raises(self, service):
        with pytest.raises(KeyError):
            service.edit_device("nope", name="x")
