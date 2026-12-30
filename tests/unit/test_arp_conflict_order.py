"""DEV-16B-07: SR-20 blames the machine that claimed an address later, not the frame read later."""

from __future__ import annotations

import itertools

import pytest
from tests.unit.test_restart_and_clock import CAMERA, LAPTOP, ROUTER, T0, arp

from sentrypi.clock import FrozenClock
from sentrypi.context import Application
from sentrypi.services.capture.aggregator import MetricAggregator

IP = "10.10.10.13"


def blamed(claims):
    """MACs of the devices SR-20's evidence is held against, for (mac, second) in arrival order."""
    aggregator = MetricAggregator(mac_to_device=lambda mac: mac)
    return [obs.device_id for mac, s in claims for obs in aggregator.ingest(arp(T0 + s, mac, IP), device_id=mac)]


def test_a_late_frame_of_the_former_holder_is_no_conflict():
    assert blamed([(CAMERA, 0), (LAPTOP, 30), (CAMERA, 5), (LAPTOP, 60)]) == [LAPTOP]


def test_a_takeover_read_in_the_wrong_order_is_still_found():
    assert blamed([(LAPTOP, 30), (CAMERA, 5)]) == [LAPTOP]


def test_two_machines_that_keep_claiming_it_are_both_found():
    assert set(blamed([(CAMERA, 0), (LAPTOP, 10), (CAMERA, 20), (LAPTOP, 30)])) == {CAMERA, LAPTOP}


def test_a_late_claim_while_another_machine_used_it_is_a_conflict():
    """The laptop has it from second 30 to 90; the camera claims it at 60, read afterwards."""
    assert CAMERA in blamed([(CAMERA, 0), (LAPTOP, 30), (LAPTOP, 90), (CAMERA, 60)])


@pytest.mark.parametrize(("second", "expected"), [(9.999, []), (10, [CAMERA]), (10.001, [CAMERA])])
def test_just_before_at_and_just_after_the_holders_claim(second, expected):
    """The laptop took it at 10. Of two claims at one instant the one read last is the later one."""
    assert blamed([(CAMERA, 0), (LAPTOP, 10), (CAMERA, second)])[1:] == expected


@pytest.mark.parametrize("claims", [2, 3, 4])
def test_no_order_of_arrival_blames_the_wrong_machine_or_hides_a_conflict(claims):
    for macs in itertools.product((CAMERA, LAPTOP, ROUTER), repeat=claims):
        frames = [(mac, second) for second, mac in enumerate(macs)]
        in_order = set(blamed(frames))
        for arrival in itertools.permutations(frames):
            found = set(blamed(arrival))
            assert found <= in_order, arrival
            assert bool(found) == bool(in_order), arrival


def test_other_addresses_are_separate():
    aggregator = MetricAggregator(mac_to_device=lambda mac: mac)
    for mac, ip in ((CAMERA, IP), (LAPTOP, "10.10.10.14"), (CAMERA, IP)):
        assert aggregator.ingest(arp(T0, mac, ip), device_id=mac) == []


def test_through_the_application(settings):
    app = Application(settings, clock=FrozenClock(start=T0), notify=False)
    try:
        for now, frame in ((0, arp(T0, CAMERA, IP)), (30, arp(T0 + 30, LAPTOP, IP)), (31, arp(T0 + 5, CAMERA, IP)),
                           (60, arp(T0 + 60, LAPTOP, IP))):
            app.tick(T0 + now, packets=[frame])
        found = [a for a in app.alerts.list(limit=50) if a.rule_id == "SR-20"]
        assert [a.device_id for a in found] == [app.devices.get_by_mac(LAPTOP).device_id]
    finally:
        app.stop()
