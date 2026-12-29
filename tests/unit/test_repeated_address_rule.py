"""DEF-12B3B-01: SR-26 is about one outside address, so an event must name one."""

from __future__ import annotations

import dataclasses

import pytest

from sentrypi.core.models import Observation
from sentrypi.hal.interfaces import PacketMeta
from sentrypi.services.capture.aggregator import MetricAggregator
from sentrypi.services.rules.engine import RuleEngine, load_rules

NOW, DEV = 1_700_000_000.0, "dev-1"
LIMIT = 500


@pytest.fixture
def engine(config_dir):
    return RuleEngine([s for s in load_rules(config_dir / "static_rules.yaml") if s.id == "SR-26"])


def contact(**fields):
    return Observation(kind="port_contact", device_id=DEV, ts=NOW,
                       fields={"dport": 443, "external": True, "lan": False, **fields})


def alerts(engine, observations):
    for obs in observations:
        engine.observe(obs)
    return [d.alert for d in engine.evaluate(NOW)]


INVALID = [
    {}, {"dst_ip": None}, {"dst_ip": ""}, {"dst_ip": " "}, {"dst_ip": "None"}, {"dst_ip": "not-an-ip"},
    {"dst_ip": "8.8.8"}, {"dst_ip": "8.8.8.999"}, {"dst_ip": "8.8.8.8/32"}, {"dst_ip": "8.8.8.8:443"},
    {"dst_ip": "2001:db8:::1"}, {"dst_ip": 134744072}, {"dst_ip": True}, {"dst_ip": ["8.8.8.8"]},
    {"dst_ip": b"\x08\x08\x08\x08"}, {"dst_ip": "0.0.0.0"}, {"dst_ip": "::"}, {"dst_ip": "127.0.0.1"},
    {"dst_ip": "224.0.0.251"}, {"dst_ip": "ff02::fb"}, {"dst_ip": "255.255.255.255"},
]


class TestEngineBoundary:
    @pytest.mark.parametrize("fields", INVALID, ids=repr)
    def test_an_event_without_a_valid_address_never_counts(self, engine, fields):
        assert alerts(engine, [contact(**fields)] * (LIMIT + 1)) == []
        assert engine.incomplete["SR-26"] == LIMIT + 1, "left out, and visibly so"

    @pytest.mark.parametrize("address", ["8.8.8.8", "2606:4700:4700::1111"])
    @pytest.mark.parametrize(("times", "fires"), [(LIMIT, False), (LIMIT + 1, True)])
    def test_one_valid_address_over_the_limit_still_fires(self, engine, address, times, fires):
        found = alerts(engine, [contact(dst_ip=address)] * times)
        assert len(found) == fires and not engine.incomplete
        if fires:
            assert (found[0].severity.value, found[0].evidence["dst_ip"]) == ("critical", address)
            assert (found[0].evidence["observed"], found[0].evidence["matched"]) == (times, times)

    def test_connections_spread_over_two_addresses_do_not(self, engine):
        assert alerts(engine, [contact(dst_ip=f"8.8.8.{i % 2}") for i in range(LIMIT * 2)]) == []

    def test_invalid_events_do_not_top_up_a_valid_address(self, engine):
        valid, broken = [contact(dst_ip="8.8.8.8")], [contact()] * LIMIT
        assert alerts(engine, valid * LIMIT + broken) == []
        found = alerts(engine, valid)
        assert found[0].evidence["dst_ip"] == "8.8.8.8" and found[0].evidence["matched"] == LIMIT + 1

    def test_two_spellings_of_an_address_are_one_address(self, engine):
        spelt = ["2606:4700:4700::1111", "2606:4700:4700:0:0:0:0:1111"]
        found = alerts(engine, [contact(dst_ip=spelt[i % 2]) for i in range(LIMIT + 1)])
        assert [a.evidence["dst_ip"] for a in found] == [spelt[0]]

    def test_invalid_events_cannot_push_valid_ones_out_of_the_window(self, engine, monkeypatch):
        from sentrypi.services.rules import engine as module

        monkeypatch.setattr(module, "MAX_WINDOW_ITEMS", 10)
        broken = [contact(dst_ip=f"bad-{i}") for i in range(50)]
        assert len(alerts(engine, [contact(dst_ip="8.8.8.8")] * (LIMIT + 1) + broken)) == 1


class TestProducers:
    """``MetricAggregator`` makes every event about a destination. What does it say without one?"""

    @staticmethod
    def observe(**fields):
        frame = PacketMeta(ts=NOW, src_mac="02:00:00:00:00:01", dst_mac="02:00:00:00:00:02",
                           src_ip="192.168.1.5", **{"length": 60, "is_outbound": True, **fields})
        return MetricAggregator().ingest(frame, device_id=DEV)

    @pytest.mark.parametrize("address", [None, "", "not-an-ip", "8.8.8.999", "0.0.0.0", "224.0.0.1"])
    @pytest.mark.parametrize("frame", [
        {"proto": "tcp", "sport": 5, "dport": 443, "flags": "SYN"},
        {"proto": "udp", "dport": 443, "length": 1500},
        {"proto": "icmp"},
    ], ids=lambda f: f["proto"])
    def test_a_frame_without_a_valid_destination_is_never_external(self, frame, address):
        made = self.observe(dst_ip=address, **frame)
        assert not [o for o in made if o.kind in {"external_contact", "external_connection"}]
        assert not [o for o in made if o.fields.get("external")]

    def test_a_valid_one_is(self, engine):
        made = self.observe(dst_ip="8.8.8.8", proto="tcp", sport=5, dport=443, flags="SYN")
        event = next(o for o in made if o.kind == "port_contact")
        assert event.fields["external"] and event.fields["dst_ip"] == "8.8.8.8"
        assert len(alerts(engine, [dataclasses.replace(event) for _ in range(LIMIT + 1)])) == 1
