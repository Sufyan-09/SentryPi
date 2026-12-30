"""What a restart and a corrected system clock must not do to the device list and the rules."""

from __future__ import annotations

import time

import pytest

from sentrypi.clock import Clock, FrozenClock
from sentrypi.context import Application
from sentrypi.core.models import Alert, DeviceClass, Severity
from sentrypi.hal.interfaces import PacketMeta

T0 = 1_700_000_000.0
ROUTER, CAMERA, LAPTOP = (f"08:00:27:AA:AA:{n}" for n in ("01", "11", "30"))
ROUTER_IP, CAMERA_IP, LAPTOP_IP = "10.10.10.1", "10.10.10.11", "10.10.10.30"
OTHER_NETWORK, OUTSIDE = "192.168.56.5", "8.8.8.8"


def packet(ts, src, src_ip, dst=CAMERA, dst_ip=CAMERA_IP, **kw):
    fields = {"proto": "tcp", "sport": 50000, "dport": 443, "flags": "ACK", "length": 100,
              "is_outbound": True, **kw}
    return PacketMeta(ts=ts, src_mac=src, dst_mac=dst, src_ip=src_ip, dst_ip=dst_ip, **fields)


def arp(ts, mac, ip):
    return packet(ts, mac, ip, dst="FF:FF:FF:FF:FF:FF", dst_ip="10.10.10.254", proto="arp",
                  sport=None, dport=None, flags="")


@pytest.fixture
def boot(settings):
    """Start an appliance on the same database: ``boot(ts)`` again is a restart."""
    running = []

    def start(ts):
        if running:
            running.pop().stop()
        app = Application(settings, clock=FrozenClock(start=ts), notify=False)
        running.append(app)
        return app

    yield start
    for app in running:
        app.stop()


class TestAddressAfterARestart:
    @pytest.mark.parametrize("passed_on_for", [OTHER_NETWORK, CAMERA_IP, LAPTOP_IP, OUTSIDE])
    def test_a_routed_packet_first_does_not_change_the_routers_address(self, boot, passed_on_for):
        boot(T0).tick(T0, packets=[arp(T0, ROUTER, ROUTER_IP), arp(T0, CAMERA, CAMERA_IP)])
        app = boot(T0 + 600)
        app.tick(T0 + 600, packets=[packet(T0 + 600, ROUTER, passed_on_for)])
        router = app.devices.get_by_mac(ROUTER)
        assert (router.ip, router.first_seen, router.last_seen) == (ROUTER_IP, T0, T0 + 600)
        assert app.devices.get_by_mac(CAMERA).ip == CAMERA_IP

    def test_what_the_owner_decided_survives(self, boot):
        app = boot(T0)
        app.tick(T0, packets=[arp(T0, ROUTER, ROUTER_IP)])
        device_id = app.devices.get_by_mac(ROUTER).device_id
        app.discovery.verify_device(device_id, trusted=True)
        app.discovery.edit_device(device_id, name="Hall router", labels=["core"], now=T0)
        before = app.devices.get(device_id)
        app = boot(T0 + 600)
        app.tick(T0 + 600, packets=[packet(T0 + 600, ROUTER, OTHER_NETWORK)])
        after = app.devices.get(device_id)
        for field in ("ip", "name", "labels", "trust", "hostname", "vendor", "device_class", "first_seen"):
            assert getattr(after, field) == getattr(before, field), field

    def test_arp_still_changes_it(self, boot):
        boot(T0).tick(T0, packets=[arp(T0, ROUTER, ROUTER_IP)])
        app = boot(T0 + 600)
        app.tick(T0 + 600, packets=[packet(T0 + 600, ROUTER, OTHER_NETWORK), arp(T0 + 600, ROUTER, "10.10.10.254")])
        assert app.devices.get_by_mac(ROUTER).ip == "10.10.10.254"

    def test_arp_for_an_address_in_use_does_not(self, boot):
        boot(T0).tick(T0, packets=[arp(T0, ROUTER, ROUTER_IP), arp(T0, CAMERA, CAMERA_IP)])
        app = boot(T0 + 60)
        app.tick(T0 + 60, packets=[arp(T0 + 60, CAMERA, ROUTER_IP)])
        assert app.devices.get_by_mac(CAMERA).ip == CAMERA_IP
        assert app.devices.get_by_mac(ROUTER).ip == ROUTER_IP

    def test_a_newcomer_does_not_take_a_known_address(self, boot):
        app = boot(T0)
        app.tick(T0, packets=[arp(T0, CAMERA, CAMERA_IP)])
        # An hour later even a lapsed address is not given away on the word of an IP packet.
        app.tick(T0 + 3600, packets=[packet(T0 + 3600, ROUTER, CAMERA_IP)])
        assert app.devices.get_by_mac(ROUTER).ip is None

    def test_a_known_router_waits_for_arp(self, boot):
        app = boot(T0)
        app.tick(T0, packets=[packet(T0, ROUTER, OUTSIDE, is_outbound=False)])
        app.devices.set_class(app.devices.get_by_mac(ROUTER).device_id, DeviceClass.ROUTER,
                              source="traffic", reason="passes packets on")
        app = boot(T0 + 600)
        app.tick(T0 + 600, packets=[packet(T0 + 600, ROUTER, OTHER_NETWORK)])
        assert app.devices.get_by_mac(ROUTER).ip is None
        app.tick(T0 + 620, packets=[arp(T0 + 620, ROUTER, ROUTER_IP)])
        assert app.devices.get_by_mac(ROUTER).ip == ROUTER_IP

    def test_a_guess_from_an_ip_packet_is_corrected_by_arp(self, boot):
        """The first packet ever from an unknown router can be one it passed on."""
        app = boot(T0)
        app.tick(T0, packets=[packet(T0, ROUTER, OTHER_NETWORK)])
        app.tick(T0 + 20, packets=[arp(T0 + 20, ROUTER, ROUTER_IP)])
        assert app.devices.get_by_mac(ROUTER).ip == ROUTER_IP


def test_a_known_device_does_not_join_again_after_a_restart(boot, monkeypatch):
    monkeypatch.setattr(Application, "is_live", True)
    monkeypatch.setattr("sentrypi.hal.mock.drivers.MockPacketSource.start", lambda self: None, raising=False)
    for ts, joined in ((T0, 2), (T0 + 7200, 0)):
        app = boot(ts)
        app.give_consent(actor="owner")
        app.start()
        app.tick(ts, packets=[arp(ts, CAMERA, CAMERA_IP), arp(ts, ROUTER, ROUTER_IP)])
        assert len([a for a in app.alerts.list(limit=100) if a.rule_id == "SR-05" and a.ts >= ts]) == joined
    app.tick(ts + 1, packets=[arp(ts + 1, LAPTOP, LAPTOP_IP)])
    assert len([a for a in app.alerts.list(limit=100) if a.rule_id == "SR-05" and a.ts > ts]) == 1


class TestTheClockGoesBack:
    def test_last_seen_and_first_seen_do_not(self, boot):
        app = boot(T0)
        app.tick(T0, packets=[arp(T0, CAMERA, CAMERA_IP), arp(T0, ROUTER, ROUTER_IP)])
        app.tick(T0 + 1000, packets=[arp(T0 + 1000, CAMERA, CAMERA_IP)])
        app = boot(T0 - 5000)  # started again with a clock that is behind
        app.tick(T0 - 5000, packets=[packet(T0 - 5000, CAMERA, CAMERA_IP)])
        app.tick(T0 - 4980, packets=[packet(T0 - 4980, CAMERA, CAMERA_IP)])
        camera, router = app.devices.get_by_mac(CAMERA), app.devices.get_by_mac(ROUTER)
        assert (camera.first_seen, camera.last_seen) == (T0, T0 + 1000)
        assert (router.first_seen, router.last_seen) == (T0, T0), "it sent nothing, so nothing changed"
        # Once the clock has passed the stored time, it moves again.
        app.tick(T0 + 2000, packets=[packet(T0 + 2000, CAMERA, CAMERA_IP)])
        assert app.devices.get_by_mac(CAMERA).last_seen == T0 + 2000
        assert app.devices.get_by_mac(ROUTER).last_seen == T0

    def test_an_announcement_does_not_move_it_back_either(self, boot):
        app = boot(T0)
        app.devices.ensure(CAMERA, ip=CAMERA_IP, ts=T0)
        returned = app.devices.ensure(CAMERA, ts=T0 - 500, hostname="camera")
        assert returned.last_seen == app.devices.get_by_mac(CAMERA).last_seen == T0

    def test_housekeeping_goes_on(self, boot):
        app = boot(T0)
        app.tick(T0)
        seen = []
        app.bus.subscribe("system.status", lambda _event, payload: seen.append(payload))
        app.tick(T0 - 7200)
        app.tick(T0 - 7200 + 61)
        assert len(seen) == 1, "the minute check runs a minute later, not two hours later"

    def test_rules_do_not_add_the_time_that_was_undone(self, boot):
        """SR-08 allows 50 connections an hour: 40 before and 40 after the step is not 80."""
        app = boot(T0)

        def connections(start):
            return [packet(start + i, CAMERA, CAMERA_IP, dst=ROUTER, dst_ip=OUTSIDE, sport=40000 + int(start) % 1000 + i,
                           flags="SYN") for i in range(40)]

        app.tick(T0 + 60, packets=connections(T0))
        app.tick(T0 - 3000, packets=connections(T0 - 3060))
        assert "SR-08" not in {a.rule_id for a in app.alerts.list(limit=100)}

    def test_an_alert_from_the_future_does_not_silence_the_next_one(self, boot):
        def alert(alert_id, ts):
            return Alert(alert_id=alert_id, ts=ts, severity=Severity.HIGH, title="t", source="rules",
                         rule_id="SR-01", device_id="d")

        alerts = boot(T0).alerts
        assert alerts.insert(alert("a", T0 + 86400), cooldown_s=900)
        assert alerts.insert(alert("b", T0), cooldown_s=900)
        assert not alerts.insert(alert("c", T0 + 100), cooldown_s=900)
        assert not alerts.insert(alert("d", T0 - 100), cooldown_s=900), "the same episode, seen out of order"


class TestTheMachineWasSuspended:
    def test_nobody_is_called_silent_for_it(self, boot):
        app = boot(T0)
        app.tick(T0, packets=[arp(T0, CAMERA, CAMERA_IP)])
        app.discovery.verify_device(app.devices.get_by_mac(CAMERA).device_id, trusted=True)
        assert app.is_live is False
        app.hal.packet_source.traffic = None  # packets come from a network from here on
        assert app.is_live is True
        app.tick(T0 + 1, packets=[])
        app.tick(T0 + 30 * 3600, packets=[])
        assert "SR-16" not in {a.rule_id for a in app.alerts.list(limit=100)}
        last = T0 + 30 * 3600
        for minute in range(1, 25 * 60):
            app.tick(last + minute * 60, packets=[])
        assert "SR-16" in {a.rule_id for a in app.alerts.list(limit=100)}, "a day of listening is"


def test_the_live_clock_is_the_system_clock(monkeypatch):
    """The kernel stamps packets with it; a clock of our own would drift away from them."""
    clock = Clock()
    monkeypatch.setattr(time, "time", lambda: T0 - 3600)
    assert clock.now() == T0 - 3600
    assert Clock(time_scale=60.0, epoch=5.0).now() == pytest.approx(5.0, abs=1)
