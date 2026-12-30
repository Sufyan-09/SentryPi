"""What SentryPi says about how much of the network it hears, and about what it does not read."""

from __future__ import annotations

import itertools
import random

import pytest

from sentrypi.clock import FrozenClock
from sentrypi.context import Application
from sentrypi.hal.interfaces import PacketMeta
from sentrypi.hal.real.capture import UnsupportedFrames
from sentrypi.services.capture import visibility
from sentrypi.services.capture.visibility import BROADCAST, Visibility

T0 = 1_700_000_000.0
A, B, C, SELF = (f"02:00:00:00:00:{n}" for n in ("0A", "0B", "0C", "50"))
MULTICAST = "01:00:5E:00:00:FB"


class Listener:
    """Feeds frames minute by minute and asks for the verdict."""

    def __init__(self):
        self.v, self.now = Visibility(), T0
        self.v.report(T0)

    def minutes(self, count, *frames):
        for _ in range(count):
            for src, dst, n in frames:
                self.v.observe(src, dst, n, self.now, {SELF})
            self.now += 60
        return self.state

    @property
    def state(self):
        return self.v.report(self.now)["state"]


CHATTER = [(A, BROADCAST, 2), (B, MULTICAST, 3), (C, BROADCAST, 1)]


class TestVerdict:
    def test_other_devices_conversations_are_visible(self):
        ear = Listener()
        assert ear.minutes(2, *CHATTER, (A, B, 10)) == "third_party_visible"

    def test_only_broadcasts_is_a_limited_position(self):
        ear = Listener()
        assert ear.minutes(9, *CHATTER) == "undetermined", "just started"
        assert ear.minutes(2, *CHATTER) == "limited"

    def test_traffic_with_the_appliance_itself_proves_nothing(self):
        """A managed SentryPi on a switch port hears its own web console, both ways."""
        ear = Listener()
        assert ear.minutes(20, *CHATTER, (A, SELF, 500), (SELF, A, 500)) == "limited"
        window = ear.v.report(ear.now)["window"]
        assert (window["unicast_appliance"], window["unicast_third_party"]) == (20_000, 0)

    def test_the_few_frames_a_switch_floods_do_not_hide_it(self):
        ear = Listener()
        assert ear.minutes(1, (A, B, 6), *CHATTER) == "undetermined"
        assert ear.minutes(60, *CHATTER) == "limited"
        assert Listener().minutes(59, (A, BROADCAST, 5), (B, BROADCAST, 5), (A, B, 0)) == "limited"

    @pytest.mark.parametrize("frames", [
        [], [(A, BROADCAST, 0)], [(A, BROADCAST, 50)], [(SELF, BROADCAST, 50)],
    ], ids=["silence", "nothing", "one lonely device", "only this appliance"])
    def test_a_quiet_network_is_not_a_fault(self, frames):
        assert Listener().minutes(300, *frames) == "undetermined"

    def test_a_quiet_night_after_a_busy_day_is_not_a_fault(self):
        ear = Listener()
        ear.minutes(60, *CHATTER, (A, B, 100))
        states = [ear.minutes(1, (A, BROADCAST, 1)) for _ in range(300)]
        assert "limited" not in states and states[-1] == "undetermined"

    def test_a_mirror_port_that_stops_working_is_noticed(self):
        ear = Listener()
        ear.minutes(60, *CHATTER, (A, B, 20))
        assert ear.minutes(65, *CHATTER) == "limited"
        assert ear.minutes(2, *CHATTER, (A, B, 50)) == "third_party_visible", "and it recovers"

    def test_an_outage_or_a_changed_clock_starts_it_again(self):
        ear = Listener()
        assert ear.minutes(20, *CHATTER) == "limited"
        ear.v.restart(ear.now)
        assert ear.v.report(ear.now)["reason"] == "starting"
        assert ear.v.report(ear.now)["totals"]["broadcast"] == 60, "totals since start stay"

    def test_no_wording_promises_completeness(self):
        ear = Listener()
        ear.minutes(5, (A, B, 100))
        report = ear.v.report(ear.now)
        assert "cannot" in report["detail"]
        for title, detail in visibility._TEXT.values():  # noqa: SLF001
            text = f"{title} {detail}".lower()
            assert not any(word in text for word in ("comprehensive", "complete", "everything", "full visib"))

    def test_it_says_when_it_cannot_judge(self):
        v = Visibility()
        for kwargs, state in (({"capturing": False}, "unavailable"), ({"simulated": True}, "simulated"),
                              ({"own_known": False}, "undetermined")):
            assert v.report(T0, **kwargs)["state"] == state

    def test_memory_is_bounded(self):
        v = Visibility()
        for i in range(5000):
            v.observe(f"02:00:00:00:{i >> 8:02X}:{i & 255:02X}", BROADCAST, 1, T0 + i * 60, set())
        assert len(v._buckets) <= 62  # noqa: SLF001
        for i in range(5000):
            v.observe(f"02:00:00:01:{i >> 8:02X}:{i & 255:02X}", BROADCAST, 1, T0 + 5000 * 60, set())
        assert len(v._buckets[-1][2]) <= visibility.MAX_SENDERS  # noqa: SLF001


@pytest.fixture
def app(settings, monkeypatch):
    """An appliance whose packets are not simulated, with one network adapter."""
    monkeypatch.setattr(Application, "is_live", True)
    application = Application(settings, clock=FrozenClock(start=T0), notify=False)
    monkeypatch.setattr(application.hal.identity, "own_macs", lambda: {SELF}, raising=False)
    application.own_macs = {SELF}
    application.hal.packet_source._running = True  # noqa: SLF001
    yield application
    application.stop()


def frame(ts, src, dst, *, packets=1, proto="tcp", ip="10.10.10.11"):
    return PacketMeta(ts=ts, src_mac=src, dst_mac=dst, src_ip=ip, dst_ip="10.10.10.20", proto=proto, sport=5000,
                      dport=1883, length=100 * packets, is_outbound=True, flags="ACK", packets=packets)


class TestInTheApplication:
    def test_merged_packets_count_one_by_one(self, app):
        app.tick(T0, packets=[frame(T0, A, B, packets=40), frame(T0, A, SELF, packets=7)])
        seen = app.capture_status()["visibility"]
        assert seen["totals"] == {"broadcast": 0, "multicast": 0, "unicast_appliance": 7, "unicast_third_party": 40}

    def test_ipv6_keeps_a_known_device_seen_and_counts_as_heard(self, app, monkeypatch):
        app.tick(T0, packets=[frame(T0, A, B)])
        first = app.devices.get_by_mac(A)
        batches = iter([[UnsupportedFrames(A, B, 30, T0 + 600, True), UnsupportedFrames(C, B, 5, T0 + 600, True),
                         UnsupportedFrames(B, "01:80:C2:00:00:00", 9, T0 + 600, False)]])
        monkeypatch.setattr(app.hal.packet_source, "drain_unsupported", lambda: next(batches, []), raising=False)
        app.tick(T0 + 601, packets=[])
        device = app.devices.get_by_mac(A)
        assert (device.last_seen, device.first_seen, device.ip) == (T0 + 600, T0, first.ip)
        assert app.devices.get_by_mac(C) is None, "too little to register a device"
        totals = app.capture_status()["visibility"]["totals"]
        assert (totals["unicast_third_party"], totals["multicast"]) == (36, 0)

    def test_a_limited_position_is_reported_and_logged_once(self, app, caplog):
        caplog.set_level("INFO")
        rng = random.Random(3)
        app.give_consent(actor="owner")
        for minute in range(30):
            now = T0 + minute * 60
            app.clock._frozen = now  # noqa: SLF001
            app.tick(now, packets=[frame(now + rng.random(), mac, BROADCAST, proto="arp") for mac in (A, B, C, A)])
        assert app.status()["capture"]["visibility"]["state"] == "limited"
        assert caplog.text.count("may be hearing only part") == 1

    def test_a_simulation_is_not_judged(self, application):
        assert application.capture_status()["visibility"]["state"] == "simulated"


def test_addresses_are_the_ones_the_driver_writes():
    """The driver writes addresses in upper case; a mismatch would call our own traffic foreign."""
    from sentrypi.hal.real.capture import _mac

    assert _mac(b"\xff" * 6) == BROADCAST
    assert all(m == m.upper() for m in itertools.chain((A, B, SELF)))
