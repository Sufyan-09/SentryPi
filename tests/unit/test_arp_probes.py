"""DEV-16B-08: asking whether an address is free is not using it (RFC 5227), so SR-20 stays silent."""

from __future__ import annotations

import itertools

import pytest
from tests.unit.test_restart_and_clock import CAMERA, LAPTOP, ROUTER, T0, arp

from sentrypi.clock import FrozenClock
from sentrypi.context import Application
from sentrypi.services.capture.aggregator import MetricAggregator

PROBE, IP, OTHER = "0.0.0.0", "10.10.10.13", "10.10.10.14"  # noqa: S104


def blamed(*frames):
    """MACs that SR-20's evidence is held against, for (mac, sender address, second) in arrival order."""
    aggregator = MetricAggregator(mac_to_device=lambda mac: mac)
    return [obs.device_id for mac, ip, s in frames for obs in aggregator.ingest(arp(T0 + s, mac, ip), device_id=mac)]


@pytest.mark.parametrize("machines", [2, 3])
@pytest.mark.parametrize("gap", [0, 0.001, 1, 3600])
def test_probes_of_different_machines_are_no_conflict(machines, gap):
    """Every order, each machine probing three times as the RFC tells it to."""
    for order in itertools.permutations((CAMERA, LAPTOP, ROUTER)[:machines]):
        assert blamed(*((mac, PROBE, n * gap) for n, mac in enumerate(order * 3))) == []


def test_probe_then_announcement_then_use_is_an_ordinary_start():
    start = [(CAMERA, PROBE, 0), (CAMERA, PROBE, 1), (CAMERA, IP, 2), (CAMERA, IP, 4)]
    assert blamed(*start, (LAPTOP, PROBE, 5), (LAPTOP, OTHER, 7), (LAPTOP, OTHER, 9)) == []


def test_a_probe_for_an_address_in_use_is_not_a_claim():
    """The laptop asks for the camera's address, is answered, and takes another one."""
    assert blamed((CAMERA, IP, 0), (LAPTOP, PROBE, 1), (CAMERA, IP, 1.1), (LAPTOP, OTHER, 3)) == []


@pytest.mark.parametrize("probes_first", [True, False])
def test_a_real_conflict_is_still_found(probes_first):
    probes = [(LAPTOP, PROBE, 1), (LAPTOP, PROBE, 2)] if probes_first else []
    assert blamed((CAMERA, IP, 0), *probes, (LAPTOP, IP, 3)) == [LAPTOP]


def test_a_probe_does_not_disturb_the_order_of_claims():
    """DEV-16B-07: the camera's late frame is still no new claim, with probes in between."""
    assert blamed((CAMERA, IP, 0), (LAPTOP, PROBE, 29), (LAPTOP, IP, 30), (ROUTER, PROBE, 31), (CAMERA, IP, 5),
                  (LAPTOP, IP, 60)) == [LAPTOP]


@pytest.mark.parametrize("ip", ["0.0.0.1", "10.0.0.0", "169.254.7.7", "255.255.255.255"])
def test_only_the_probe_address_is_exempt(ip):
    assert blamed((CAMERA, ip, 0), (LAPTOP, ip, 1)) == [LAPTOP]


def test_an_ordinary_reassignment_is_still_reported():
    """Unchanged policy (OBS-16C-01): the address passes from the camera to the laptop by DHCP."""
    assert blamed((CAMERA, IP, 0), (LAPTOP, PROBE, 7000), (LAPTOP, IP, 7002)) == [LAPTOP]


def test_through_the_application(settings):
    app = Application(settings, clock=FrozenClock(start=T0), notify=False)

    def conflicts():
        return [a.device_id for a in app.alerts.list(limit=50) if a.rule_id == "SR-20"]

    try:
        app.tick(T0, packets=[arp(T0, CAMERA, PROBE)])
        app.tick(T0 + 30, packets=[arp(T0 + 30, LAPTOP, PROBE)])
        assert conflicts() == []
        for mac in (CAMERA, LAPTOP):  # the probe was observed: the machine is known, without an address
            device = app.devices.get_by_mac(mac)
            assert device.last_seen >= T0 and not device.ip
        app.tick(T0 + 32, packets=[arp(T0 + 32, CAMERA, IP)])
        app.tick(T0 + 34, packets=[arp(T0 + 34, LAPTOP, IP)])
        assert conflicts() == [app.devices.get_by_mac(LAPTOP).device_id]
    finally:
        app.stop()
