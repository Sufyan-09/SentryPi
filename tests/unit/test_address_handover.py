"""OBS-16C-01: SR-20 tells an address that changed hands from two machines that use one address."""

from __future__ import annotations

import pytest
from tests.unit.test_restart_and_clock import CAMERA, LAPTOP, ROUTER, T0, arp, packet

from sentrypi.clock import FrozenClock
from sentrypi.context import Application
from sentrypi.services.llm.templates import render_template

IP = "10.10.10.13"
DAY = 86400


@pytest.fixture
def boot(settings):
    running = []

    def start(at=T0, **changes):
        while running:
            running.pop().stop()
        running.append(Application(settings.model_copy(update=changes), clock=FrozenClock(start=at), notify=False))
        return running[-1]

    yield start
    while running:
        running.pop().stop()


def play(app, *frames):
    """Frames in arrival order, one tick each, never going back in time."""
    now = T0
    for frame in frames:
        now = max(now, frame.ts)
        app.tick(now, packets=[frame])
    return sorted((a.severity.value, a.device_name) for a in found(app))


def found(app):
    return [a for a in app.alerts.list(limit=50) if a.rule_id == "SR-20"]


def severities(app, *frames):
    return sorted(severity for severity, _ in play(app, *frames))


def claim(mac, second, ip=IP):
    return arp(T0 + second, mac, ip)


@pytest.mark.parametrize("gap", [30, 600, 4000, DAY])
def test_an_address_that_passed_on_once_is_a_low_alert(boot, gap):
    assert severities(boot(), claim(CAMERA, 0), claim(LAPTOP, gap), claim(LAPTOP, gap + 60)) == ["low"]


def test_the_low_alert_says_what_is_known_and_what_is_not(boot):
    app = boot()
    play(app, claim(CAMERA, 0), claim(LAPTOP, 4000))
    alert = found(app)[0]
    assert alert.title.startswith("Address changed hands")
    assert alert.evidence["evidence_strength"] == "weak"
    assert (alert.evidence["ip"], alert.evidence["mac_a"], alert.evidence["mac_b"]) == (IP, CAMERA, LAPTOP)
    text = render_template(alert)
    assert "passed from one device to another" in text and "cannot see from this alone" in text


@pytest.mark.parametrize("back", [1, 30, 3600])
def test_the_former_holder_claiming_it_again_is_high(boot, back):
    assert "high" in severities(boot(), claim(CAMERA, 0), claim(LAPTOP, 100), claim(CAMERA, 100 + back))


def test_getting_an_old_address_back_much_later_is_not(boot):
    assert severities(boot(), claim(CAMERA, 0), claim(LAPTOP, DAY), claim(CAMERA, 3 * DAY)) == ["low", "low"]


def test_a_high_alert_is_not_held_back_by_the_low_one_before_it(boot):
    """Both are within the 30 minutes in which the rule does not repeat itself."""
    app = boot()
    assert severities(app, claim(CAMERA, 0), claim(LAPTOP, 10)) == ["low"]
    in_use = packet(T0 + 40, CAMERA, IP)
    assert severities(app, in_use) == ["high", "low"]


def test_the_high_alert_after_a_low_one_survives_a_restart(boot):
    play(boot(), claim(CAMERA, 0), claim(LAPTOP, 10))
    app = boot(T0 + 20)
    # The new process knows no claims. It must hear both again, and not repeat the low alert.
    assert severities(app, claim(CAMERA, 20), claim(LAPTOP, 21)) == ["low"]
    assert "high" in severities(app, claim(CAMERA, 25))


def test_a_former_holder_that_only_sends_ordinary_traffic_is_heard_too(boot):
    app = boot()
    result = play(app, claim(CAMERA, 0), claim(LAPTOP, 10), packet(T0 + 40, CAMERA, IP), packet(T0 + 50, CAMERA, IP))
    assert [s for s, _ in result] == ["high", "low"]
    laptop = app.devices.get_by_mac(LAPTOP).device_id
    assert {a.device_id for a in found(app)} == {laptop}, "held against the machine that claimed it later"


def test_its_last_packets_from_before_the_claim_are_no_evidence(boot):
    frames = (claim(CAMERA, 0), claim(LAPTOP, 10), packet(T0 + 5, CAMERA, IP), packet(T0 + 11, CAMERA, IP))
    assert severities(boot(), *frames) == ["low"]


def test_repeated_claims_are_high_for_both_and_not_repeated_within_the_cooldown(boot):
    turns = [claim((CAMERA, LAPTOP)[n % 2], n * 10) for n in range(12)]
    assert severities(boot(), *turns) == ["high", "high", "low"]


def test_a_low_alert_does_not_follow_a_high_one_within_the_cooldown(boot):
    app = boot()
    play(app, claim(CAMERA, 0), claim(LAPTOP, 10), claim(CAMERA, 20), claim(LAPTOP, 30))
    before = len(found(app))
    play(app, claim(ROUTER, 40, "10.10.10.77"), claim(LAPTOP, 50, "10.10.10.77"))
    assert len(found(app)) == before


@pytest.mark.parametrize("gap", [30, DAY])
def test_the_first_claim_to_a_listed_address_is_high(boot, gap):
    app = boot(protected_targets=IP)
    assert severities(app, claim(CAMERA, 0), claim(LAPTOP, gap)) == ["high"]


def test_the_first_claim_to_the_gateway_is_high(boot, monkeypatch):
    app = boot()
    monkeypatch.setattr(app.target_guard, "gateways", lambda: {"10.10.10.1"})
    assert severities(app, claim(ROUTER, 0, "10.10.10.1"), claim(LAPTOP, 30, "10.10.10.1")) == ["high"]


def test_start_up_probes_and_announcements_raise_nothing(boot):
    app = boot()
    frames = [claim(mac, n, "0.0.0.0") for n, mac in enumerate((CAMERA, LAPTOP, CAMERA, LAPTOP))]
    assert severities(app, *frames, claim(CAMERA, 5), claim(LAPTOP, 6, "10.10.10.14"), claim(CAMERA, 7)) == []


def test_a_late_frame_of_the_former_holder_does_not_make_it_high(boot):
    frames = (claim(CAMERA, 0), claim(LAPTOP, 30), claim(CAMERA, 5), claim(LAPTOP, 60))
    assert severities(boot(), *frames) == ["low"]


@pytest.mark.parametrize("order", [(0, 1, 2), (0, 2, 1), (1, 0, 2), (1, 2, 0), (2, 0, 1), (2, 1, 0)])
def test_a_contested_address_is_high_in_every_order_of_arrival(boot, order):
    frames = [claim(CAMERA, 0), claim(LAPTOP, 10), claim(CAMERA, 20)]
    app = boot()
    app.tick(T0 + 30, packets=[frames[n] for n in order])
    assert "high" in [a.severity.value for a in found(app)]


def test_one_machine_alone_is_no_evidence_of_anything(boot):
    assert severities(boot(), claim(CAMERA, 0), packet(T0 + 5, CAMERA, IP), packet(T0 + 6, LAPTOP, IP)) == []
