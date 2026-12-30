"""DEV-16B-04: SR-09 and SR-28 count different addresses, so each must be an address."""

from __future__ import annotations

import pytest
from tests.unit.test_repeated_address_rule import INVALID

from sentrypi.core.models import Observation
from sentrypi.services.rules.engine import RuleEngine, load_rules

NOW, DEV = 1_700_000_000.0, "dev-1"
RULES = {"SR-09": ("port_contact", 20), "SR-28": ("udp_large", 10)}


@pytest.fixture(params=RULES)
def rule(request, config_dir):
    """(limit, feed): ``feed(fields)`` sends events and returns the rule's alerts."""
    kind, limit = RULES[request.param]
    engine = RuleEngine([s for s in load_rules(config_dir / "static_rules.yaml") if s.id == request.param])

    def feed(fields):
        for f in fields:
            engine.observe(Observation(kind=kind, device_id=DEV, ts=NOW, fields={"dport": 1, **f}))
        return [d.alert for d in engine.evaluate(NOW)]

    feed.engine, feed.rule_id = engine, request.param
    return limit, feed


def to(*addresses):
    return [{"dst_ip": a} for a in addresses]


@pytest.mark.parametrize("make", [
    lambda i: f"bad-{i}", lambda i: f"8.8.8.{300 + i}", lambda i: f"8.8.8.{i}/32", lambda i: f"8.8.8.{i}:80",
    lambda i: i + 1, lambda i: [f"8.8.8.{i}"], lambda i: f"host{i}.example",
], ids=["text", "bad octet", "network", "with port", "number", "list", "name"])
def test_different_malformed_values_are_not_different_addresses(rule, make):
    limit, feed = rule
    assert feed(to(*(make(i) for i in range(limit * 3)))) == []
    assert feed.engine.incomplete[feed.rule_id] == limit * 3


def test_malformed_values_do_not_top_up_valid_ones(rule):
    limit, feed = rule
    valid = [f"8.8.8.{i}" for i in range(limit)]
    unusable = [f for f in INVALID if f.get("dst_ip") not in ("127.0.0.1", "224.0.0.251", "ff02::fb", "255.255.255.255")]
    assert feed(to(*valid) + unusable * 5) == []
    (alert,) = feed(to("8.8.8.200"))
    assert (alert.evidence["distinct"], alert.evidence["matched"]) == (limit + 1, limit + 1)


@pytest.mark.parametrize("make", [
    lambda i: f"8.8.8.{i}", lambda i: f"192.168.1.{i}", lambda i: f"2001:4860::{i + 1:x}", lambda i: f"239.1.1.{i}",
], ids=["internet", "home network", "IPv6", "multicast"])
def test_every_kind_of_real_destination_still_counts(rule, make):
    """At the limit nothing, one more alerts. A flood or sweep of multicast addresses is one too."""
    limit, feed = rule
    assert feed(to(*(make(i) for i in range(limit)))) == []
    assert len(feed(to(make(limit)))) == 1


def test_a_broadcast_is_one_more_address(rule):
    limit, feed = rule
    assert feed(to(*(f"8.8.8.{i}" for i in range(limit)))) == []
    assert len(feed(to("255.255.255.255"))) == 1


def test_spellings_of_one_address_are_one_address(rule):
    limit, feed = rule
    spelt = [f"2001:db8:{'0' * a}1:{'0' * b}1::1" for a in range(4) for b in range(4)]
    spelt += [s.upper() for s in spelt]
    assert len(set(spelt)) > limit
    assert feed(to(*spelt)) == []


def test_repeats_do_not_count(rule):
    limit, feed = rule
    assert feed(to(*(f"8.8.8.{i % limit}" for i in range(500)))) == []


def test_names_looked_up_are_not_addresses(config_dir):
    """SR-32 counts different names with the same mechanism, and is unchanged."""
    engine = RuleEngine([s for s in load_rules(config_dir / "static_rules.yaml") if s.id == "SR-32"])
    for i in range(31):
        engine.observe(Observation(kind="dns_query", device_id=DEV, ts=NOW, fields={"dns_name": f"n{i}.example"}))
    assert len(engine.evaluate(NOW)) == 1 and not engine.incomplete
