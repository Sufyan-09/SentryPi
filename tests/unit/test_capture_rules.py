"""Packets in, rules out: the capture side of the static rules.

``test_rules.py`` hands the engine ready-made observations. These tests start from
packets, because that is where rules went silent before: the Pi's capture driver wrote
TCP flags as "S" while the aggregator looked for "SYN", so six rules could never fire on
real hardware and no test noticed.
"""

from __future__ import annotations

import pytest

from sentrypi.core.models import Device, DeviceClass, MetricSnapshot
from sentrypi.hal.interfaces import PacketMeta, tcp_flag_names
from sentrypi.services.capture.aggregator import MetricAggregator
from sentrypi.services.discovery.registry import device_profile
from sentrypi.services.rules.engine import RuleEngine, load_rules

T0 = 1_700_000_000.0
LAN, PEER, ROUTER_MAC, DEVICE_MAC = "192.168.1.5", "8.8.8.8", "02:00:00:00:00:01", "02:00:00:00:00:05"


class Wire:
    """An aggregator and the shipped rules, fed one packet at a time."""

    def __init__(self, config_dir) -> None:
        self.aggregator = MetricAggregator(mac_to_device={DEVICE_MAC: "dev", ROUTER_MAC: "router"}.get)
        self.engine = RuleEngine(
            load_rules(config_dir / "static_rules.yaml"),
            trust_lookup=lambda _d: "verified",
            profile_lookup=lambda d: frozenset({"iot", "bulb_or_sensor"}) if d == "dev" else frozenset(),
        )
        self.fired: dict[str, set[str]] = {}

    def packet(self, ts, *, out=True, src=LAN, dst=PEER, **fields) -> None:
        macs = (DEVICE_MAC, ROUTER_MAC) if out else (ROUTER_MAC, DEVICE_MAC)
        fields = {"proto": "tcp", "length": 74, **fields}
        self.meta(PacketMeta(ts=ts, src_mac=macs[0], dst_mac=macs[1], src_ip=src, dst_ip=dst,
                             is_outbound=out, **fields))

    def meta(self, meta: PacketMeta) -> None:
        for obs in self.aggregator.ingest(meta):
            self.engine.observe(obs)

    def connect(self, ts, sport, *, dst=PEER, dport=443, answer="SYN|ACK") -> None:
        self.packet(ts, sport=sport, dst=dst, dport=dport, flags="SYN")
        if answer:
            self.packet(ts, out=False, src=dst, dst=LAN, sport=dport, dport=sport, flags=answer)

    def rules(self, now, device="dev") -> set[str]:
        return {d.alert.rule_id for d in self.engine.evaluate(now) if d.alert.device_id == device}


@pytest.fixture
def wire(config_dir) -> Wire:
    return Wire(config_dir)


class TestRealCapturePackets:
    """Frames built by Scapy, read by the driver the Pi uses."""

    @staticmethod
    def _meta(layers, ts=T0):
        from scapy.layers.l2 import Ether

        from sentrypi.hal.real.capture import PacketMerger

        outbound = layers.src.startswith("192.168.")
        macs = (DEVICE_MAC, ROUTER_MAC) if outbound else (ROUTER_MAC, DEVICE_MAC)
        frame = Ether(src=macs[0], dst=macs[1]) / layers
        merger = PacketMerger()
        merger.add_frame(bytes(frame), ts)
        (meta,) = merger.drain(10)
        return meta

    def test_flag_names(self):
        assert [tcp_flag_names(f) for f in ("S", "SA", "R", "RA", "FPA", "")] == [
            "SYN", "SYN|ACK", "RST", "RST|ACK", "FIN|PSH|ACK", ""]

    def test_a_telnet_connection_fires_sr04(self, wire):
        from scapy.layers.inet import IP, TCP

        wire.meta(self._meta(IP(src=LAN, dst=PEER) / TCP(sport=4000, dport=23, flags="S")))
        assert {"SR-04", "SR-14"} <= wire.rules(T0)

    def test_refused_connections_fire_sr18(self, wire):
        from scapy.layers.inet import IP, TCP

        for i in range(11):
            wire.meta(self._meta(IP(src=LAN, dst=PEER) / TCP(sport=4000 + i, dport=81, flags="S")))
            wire.meta(self._meta(IP(src=PEER, dst=LAN) / TCP(sport=81, dport=4000 + i, flags="RA")))
        assert "SR-18" in wire.rules(T0)

    def test_an_outside_scan_fires_sr13_for_the_scanned_device(self, wire):
        from scapy.layers.inet import IP, TCP

        for i in range(21):
            wire.meta(self._meta(IP(src=PEER, dst=LAN) / TCP(sport=4000, dport=100 + i, flags="S")))
        fired = {(d.alert.rule_id, d.alert.device_id) for d in wire.engine.evaluate(T0)}
        assert fired == {("SR-13", "dev")}, "the router that forwarded the scan is not its target"

    def test_pings_fire_sr24(self, wire):
        from scapy.layers.inet import ICMP, IP

        for _ in range(101):
            wire.meta(self._meta(IP(src=LAN, dst=PEER) / ICMP()))
        assert wire.rules(T0) == {"SR-24"}

    def test_large_udp_packets_fire_sr28(self, wire):
        from scapy.layers.inet import IP, UDP
        from scapy.packet import Raw

        for size, expected in ((1300, False), (1450, True)):
            for i in range(11):
                wire.meta(self._meta(
                    IP(src=LAN, dst=f"8.8.8.{i}") / UDP(sport=9, dport=9) / Raw(b"x" * size)))
            assert ("SR-28" in wire.rules(T0)) is expected


class TestConnectionTracking:
    def test_a_syn_ack_is_not_a_new_connection(self, wire):
        """A device answering on port 23 did not contact port 23."""
        wire.packet(T0, sport=5000, dport=23, flags="SYN|ACK")
        assert wire.rules(T0) == set()

    def test_a_reset_of_a_healthy_connection_is_not_a_refusal(self, wire):
        for i in range(30):
            wire.connect(T0, 4000 + i)
            wire.packet(T0, out=False, src=PEER, dst=LAN, sport=443, dport=4000 + i, flags="RST")
        assert "SR-18" not in wire.rules(T0)

    def test_resets_a_scanned_device_sends_are_not_its_failures(self, wire):
        for i in range(30):
            wire.packet(T0, sport=i, dport=4000, flags="RST|ACK")
        assert wire.rules(T0) == set()

    def test_retransmitted_syns_are_one_attempt(self, wire):
        for i in range(5):
            wire.packet(T0 + i, sport=4000, dport=443, flags="SYN")
        assert wire.aggregator.counters()["port_contact"] == 1

    def test_sr29_counts_connections_that_are_open_together(self, wire):
        for i in range(60):  # one after the other
            wire.connect(T0, 4000 + i)
            wire.packet(T0, sport=4000 + i, dport=443, flags="FIN|ACK")
        for i in range(50):
            wire.connect(T0, 5000 + i)
        assert "SR-29" not in wire.rules(T0)
        wire.connect(T0, 6000)
        assert "SR-29" in wire.rules(T0)

    def test_abandoned_connections_are_forgotten(self, wire):
        for i in range(50):
            wire.connect(T0, 4000 + i)
        wire.aggregator.prune(T0 + 601)
        wire.connect(T0 + 700, 9000)
        assert "SR-29" not in wire.rules(T0 + 700)

    def test_the_connection_table_is_bounded(self, wire, monkeypatch):
        from sentrypi.services.capture import aggregator

        monkeypatch.setattr(aggregator, "MAX_FLOWS", 10)
        for i in range(50):
            wire.connect(T0, 4000 + i)
        assert len(wire.aggregator._flows) == 10  # noqa: SLF001
        assert wire.aggregator._open["dev"] == 10  # noqa: SLF001

    def test_a_refusal_between_home_devices_belongs_to_the_one_that_connected(self, wire):
        for i in range(11):
            wire.packet(T0, dst="192.168.1.9", sport=4000 + i, dport=81, flags="SYN")
            wire.meta(PacketMeta(ts=T0, src_mac=ROUTER_MAC, dst_mac=DEVICE_MAC, src_ip="192.168.1.9",
                                 dst_ip=LAN, proto="tcp", sport=81, dport=4000 + i, length=60,
                                 is_outbound=True, flags="RST|ACK"))
        assert "SR-18" in wire.rules(T0)


class TestReportRulesFromPackets:
    @pytest.mark.parametrize(("dport", "dst", "rule"), [
        (445, "192.168.1.9", "SR-23"), (25, PEER, "SR-25"), (22, PEER, "SR-27"),
    ])
    def test_single_connection_rules(self, wire, dport, dst, rule):
        wire.connect(T0, 4000, dst=dst, dport=dport)
        assert wire.rules(T0) == {rule}

    def test_sr30_upnp_leaving_the_network(self, wire):
        wire.packet(T0, proto="udp", dst="239.255.255.250", sport=9, dport=1900)
        assert wire.rules(T0) == set(), "ordinary discovery stays inside the home"
        wire.packet(T0, proto="udp", sport=9, dport=1900)
        assert wire.rules(T0) == {"SR-30"}

    def test_sr26_counts_connections_not_packets(self, wire):
        wire.connect(T0, 4000)
        for _ in range(600):
            wire.packet(T0, sport=4000, dport=443, flags="ACK")
        assert wire.rules(T0) == set()
        for i in range(501):
            wire.connect(T0 + i, 5000 + i)
        assert "SR-26" in wire.rules(T0 + 501)

    def test_sr31_silence_then_a_burst(self, wire):
        wire.packet(T0, proto="udp", dport=443)
        later = T0 + 7 * 3600
        for i in range(4):
            wire.packet(later + i, proto="udp", dport=443, length=1_000_000)
        assert "SR-31" not in wire.rules(later + 4)
        wire.packet(later + 5, proto="udp", dport=443, length=1_000_000)
        assert "SR-31" in wire.rules(later + 5)

    def test_sr31_ignores_a_slow_return(self, wire):
        wire.packet(T0, proto="udp", dport=443)
        later = T0 + 7 * 3600
        for i in range(10):
            wire.packet(later + i * 100, proto="udp", dport=443, length=1_000_000)
            assert "SR-31" not in wire.rules(later + i * 100)

    def test_sr12_does_not_recount_an_address_after_each_rollup(self, wire):
        """130 addresses in steady use added up to 520 'different' ones within an hour."""
        for quarter in range(4):
            for i in range(130):
                wire.packet(T0 + quarter * 890, proto="udp", dst=f"8.8.8.{i}", dport=443)
            wire.aggregator.rollup("dev", T0 + quarter * 890, window_s=900)
        assert "SR-12" not in wire.rules(T0 + 3 * 890)
        for i in range(501):
            wire.packet(T0 + 3000, proto="udp", dst=f"8.9.{i // 250}.{i % 250}", dport=443)
        assert "SR-12" in wire.rules(T0 + 3000)

    def test_downloads_belong_to_the_device_not_the_router(self, wire):
        wire.packet(T0, out=False, src=PEER, dst=LAN, sport=443, dport=4000, length=5000)
        assert wire.aggregator.rollup("dev", T0).bytes_in == 5000
        assert wire.aggregator.rollup("router", T0) is None


class TestDeviceProfile:
    @pytest.mark.parametrize(("fields", "expected"), [
        ({"vendor": "Espressif Inc."}, {"iot", "bulb_or_sensor"}),
        ({"name": "Hall sensor"}, {"iot", "bulb_or_sensor"}),
        ({"device_class": DeviceClass.CAMERA}, {"iot"}),
        ({"vendor": "Hikvision"}, {"iot"}),
        ({"vendor": "Xiaomi", "device_class": DeviceClass.PHONE}, set()),
        ({"vendor": "Apple, Inc."}, set()),
    ])
    def test_profile(self, fields, expected):
        assert device_profile(Device("d", DEVICE_MAC, **fields)) == expected


class TestTrainingExclusion:
    """FR-14: traffic from an attack must never be learned as normal."""

    @pytest.fixture
    def service(self, repos, tmp_path):
        from sentrypi.services.anomaly.service import AnomalyService

        return AnomalyService(repos.metrics, repos.devices, model_dir=tmp_path)

    def _snapshot(self, repos, service, device_id, ts):
        snapshot = MetricSnapshot(device_id, ts, bytes_out=1000)
        repos.metrics.upsert(snapshot)
        service.on_snapshot(snapshot)

    def test_the_snapshot_that_holds_the_attack_is_excluded(self, repos, service):
        device_id = repos.devices.ensure(DEVICE_MAC).device_id
        self._snapshot(repos, service, device_id, T0)
        service.on_rule_hit(device_id, T0 + 400, "SR-04", window_s=300)
        self._snapshot(repos, service, device_id, T0 + 900)   # collected during the attack
        self._snapshot(repos, service, device_id, T0 + 1800)  # after it
        assert [s.ts for s in repos.metrics.clean_snapshots(device_id)] == [T0, T0 + 1800]

    def test_a_condition_that_outlasts_its_alert_is_still_reported(self, config_dir):
        wire = Wire(config_dir)
        wire.connect(T0, 4000, dst="192.168.1.9", dport=445)
        assert wire.rules(T0) == {"SR-23"} and wire.engine.ongoing == []
        assert wire.rules(T0 + 60) == set()
        assert wire.engine.ongoing == [("dev", "SR-23")]

    def test_plain_web_traffic_does_not_stop_training(self, config_dir):
        wire = Wire(config_dir)
        wire.connect(T0, 4000, dport=80)
        assert [(d.alert.rule_id, d.contaminates) for d in wire.engine.evaluate(T0)] == [("SR-14", False)]
        wire.engine.evaluate(T0 + 60)
        assert wire.engine.ongoing == []
