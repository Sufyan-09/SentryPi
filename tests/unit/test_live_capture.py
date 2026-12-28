"""The Pi's capture driver: decoding, merging, limits, and recovery.

Scapy builds the frames and is the second opinion on what they contain; the driver itself
does not use it. ``test_real_interface`` needs root and runs with ``-m lab``.
"""

from __future__ import annotations

import random
import socket
import struct
import subprocess
import time

import pytest
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Dot1Q, Ether
from scapy.packet import Raw

from sentrypi.hal.errors import HalUnavailable
from sentrypi.hal.real import capture
from sentrypi.hal.real.capture import BridgeCapture, PacketMerger

T0 = 1_700_000_000.0
LAN, PEER = "192.168.1.5", "8.8.8.8"
OUT = Ether(src="02:00:00:00:00:ab", dst="02:00:00:00:00:01")
IN = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:ab")


def block_of(frames) -> bytes:
    """A TPACKET_V3 block as the kernel lays it out: (timestamp, frame, wire length)."""
    body = b""
    for ts, frame, length in frames:
        frame = frame[: capture.SNAPLEN]
        size = (48 + len(frame) + 15) & ~15
        header = struct.pack("=IIIIIIH", size, int(ts), int(ts % 1 * 1e9), len(frame), length, 1, 48)
        body += (header.ljust(48, b"\0") + frame).ljust(size, b"\0")
    return struct.pack("=IIIIII", 3, 0, 1, len(frames), 48, 48 + len(body)).ljust(48, b"\0") + body


def read(*packets, step=0.001):
    frames = [(T0 + i * step, bytes(p), len(bytes(p))) for i, p in enumerate(packets)]
    merger = PacketMerger()
    merger.add_block(block_of(frames))
    assert merger.packets == len(packets)
    return merger.drain(1000)


class TestDecoding:
    @pytest.mark.parametrize("frame", [
        OUT / IP(src=LAN, dst=PEER) / TCP(sport=4000, dport=443, flags="S"),
        IN / IP(src=PEER, dst=LAN) / TCP(sport=443, dport=4000, flags="SA"),
        OUT / IP(src=LAN, dst=PEER, options=[]) / TCP(sport=4000, dport=443, flags="FPA") / Raw(b"x" * 99),
        OUT / IP(src=LAN, dst=PEER, options=b"\x01\x01\x01\x00") / UDP(sport=9, dport=99) / Raw(b"hi"),
        OUT / Dot1Q(vlan=5) / IP(src=LAN, dst=PEER) / UDP(sport=9, dport=99) / Raw(b"hi"),
        OUT / IP(src=LAN, dst="192.168.1.9") / ICMP(),
        OUT / IP(src=LAN, dst=PEER, proto=50) / Raw(b"esp" * 20),
        OUT / IP(src=LAN, dst=PEER) / UDP(sport=4000, dport=53) / DNS(qd=DNSQR(qname="a.example.com")),
        IN / IP(src=PEER, dst=LAN) / UDP(sport=53, dport=4000)
        / DNS(qr=1, qd=DNSQR(qname="a.example.com"), an=DNSRR(rrname="a.example.com", rdata="1.2.3.4")),
    ], ids=lambda f: f.summary()[:60])
    def test_matches_scapy(self, frame):
        frame = Ether(bytes(frame))
        (meta,) = read(frame)
        ip = frame[IP]
        layer = next((frame[kind] for kind in (TCP, UDP) if frame.haslayer(kind)), None)
        assert (meta.src_ip, meta.dst_ip, meta.length) == (ip.src, ip.dst, len(bytes(frame)))
        assert (meta.sport, meta.dport) == ((layer.sport, layer.dport) if layer else (None, None))
        assert (meta.src_mac, meta.dst_mac) == (frame.src.upper(), frame.dst.upper())
        assert meta.is_outbound is (ip.src == LAN)
        assert meta.ts == pytest.approx(T0)
        if frame.haslayer(TCP):
            assert meta.flags == capture.tcp_flag_names(str(frame[TCP].flags))
        if frame.haslayer(DNS):
            assert (meta.proto, meta.dns_name) == ("dns", "a.example.com")
        else:
            expected = {TCP: "tcp", UDP: "udp", ICMP: "icmp"}
            assert meta.proto == next((n for k, n in expected.items() if frame.haslayer(k)), "ip")

    def test_dns_over_tcp(self):
        query = bytes(DNS(qd=DNSQR(qname="tcp.example.com")))
        (meta,) = read(OUT / IP(src=LAN, dst=PEER) / TCP(sport=4000, dport=53, flags="PA")
                       / Raw(struct.pack("!H", len(query)) + query))
        assert (meta.proto, meta.dns_name) == ("dns", "tcp.example.com")

    def test_arp(self):
        (meta,) = read(OUT / ARP(op=2, hwsrc="02:00:00:00:00:ab", psrc=LAN, pdst="192.168.1.1"))
        assert (meta.proto, meta.src_ip, meta.dst_ip, meta.is_outbound) == ("arp", LAN, "192.168.1.1", True)

    def test_later_fragments_have_no_ports(self):
        (meta,) = read(OUT / IP(src=LAN, dst=PEER, frag=100, proto=17) / Raw(b"\0\x35" * 50))
        assert (meta.proto, meta.sport, meta.dns_name) == ("ip", None, None)

    def test_other_traffic_is_counted_not_read(self):
        ipv6 = IPv6(src="fe80::1", dst="fe80::2") / UDP(sport=1, dport=2) / Raw(b"x" * 100)
        tagged, multicast = OUT / Dot1Q(vlan=5) / ipv6, Ether(src=OUT.src, dst="33:33:00:00:00:01") / ipv6
        spanning_tree = Ether(src=OUT.src, dst="01:80:c2:00:00:00", type=0x26) / Raw(b"\x42\x42\x03" + b"\0" * 40)
        # By hand: Scapy asks the machine for its own addresses to complete an ARP message.
        other_arp = Ether(src=OUT.src, dst=OUT.dst, type=0x806) / Raw(b"\0\1\x86\xdd\6\4\0\1" + b"\0" * 20)
        frames = [OUT / ipv6, OUT / ipv6, tagged, multicast, spanning_tree,
                  other_arp, OUT / IP(src=LAN, dst=PEER) / UDP(sport=1, dport=2)]
        blocks = [[(T0 + i, bytes(f)[: capture.COUNT_SNAPLEN], len(bytes(f))) for i, f in enumerate(frames)],
                  [(T0 + 9, b"\0" * 10, 10)]]
        merger = PacketMerger()
        for block in blocks:
            merger.add_block(block_of(block))
        (analysed,) = merger.drain(100)
        assert (merger.packets, merger.malformed, analysed.packets) == (8, 1, 1)
        assert (merger.unsupported_ipv6, merger.unsupported_other, merger.unsupported) == (4, 2, 6)
        assert merger.packets == merger.malformed + merger.unsupported + merger.dropped + analysed.packets
        assert merger.unsupported_ipv6_bytes == sum(len(bytes(f)) for f in frames[:4])
        sender = OUT.src.upper()
        assert sorted(merger.drain_unsupported()) == sorted([
            (sender, OUT.dst.upper(), 3, T0 + 2, True), (sender, "33:33:00:00:00:01", 1, T0 + 3, True),
            (sender, "01:80:C2:00:00:00", 1, T0 + 4, False), (sender, OUT.dst.upper(), 1, T0 + 5, False)])
        assert merger.drain_unsupported() == []

    def test_a_flood_of_unsupported_senders_stays_bounded(self):
        merger = PacketMerger()
        for i in range(capture.MAX_PAIRS + 50):
            merger.add_frame(i.to_bytes(12, "big") + b"\x86\xdd" + b"\0" * 50, T0)
        assert merger.unsupported_ipv6 == capture.MAX_PAIRS + 50
        assert len(merger.drain_unsupported()) == capture.MAX_PAIRS

    def test_damaged_frames_never_raise(self):
        rng = random.Random(7)
        good = [bytes(OUT / IP(src=LAN, dst=PEER) / UDP(sport=4000, dport=53) / DNS(qd=DNSQR(qname="a.b.c"))),
                bytes(OUT / IP(src=LAN, dst=PEER) / TCP(sport=4000, dport=53, flags="PA") / Raw(b"abc")),
                bytes(OUT / ARP(psrc=LAN, pdst=PEER))]
        merger = PacketMerger()
        for _ in range(5000):
            frame = bytearray(rng.choice(good)[: rng.randint(0, 80)])
            for _ in range(rng.randint(0, 4)):
                if frame:
                    frame[rng.randrange(len(frame))] = rng.randrange(256)
            merger.add_block(block_of([(T0, bytes(frame), len(frame))]))
        merger.drain(10_000)
        assert merger.packets == 5000
        assert merger.malformed > 0


class TestMerging:
    DATA = OUT / IP(src=LAN, dst=PEER) / TCP(sport=4000, dport=443, flags="A") / Raw(b"x" * 1000)

    def test_a_download_becomes_one_record_a_second(self):
        metas = read(*[self.DATA] * 2000)  # two seconds
        assert [m.packets for m in metas] == [1000, 1000]
        assert sum(m.length for m in metas) == 2000 * len(bytes(self.DATA))
        assert {m.largest_packet for m in metas} == {len(bytes(self.DATA))}

    def test_conversations_stay_apart(self):
        other = OUT / IP(src=LAN, dst=PEER) / TCP(sport=4001, dport=443, flags="A") / Raw(b"x" * 1000)
        assert [(m.sport, m.packets) for m in read(self.DATA, other, self.DATA)] == [(4000, 2), (4001, 1)]

    def test_connection_setup_teardown_dns_and_arp_are_never_merged(self):
        ip = OUT / IP(src=LAN, dst=PEER)
        for frame in (*[ip / TCP(sport=1, dport=2, flags=f) for f in ("S", "FA", "R")],
                      ip / UDP(sport=1, dport=53) / DNS(qd=DNSQR(qname="a.b")), OUT / ARP(psrc=LAN)):
            assert len(read(frame, frame, frame)) == 3
        fin = ip / TCP(sport=4000, dport=443, flags="FA")
        assert [m.flags for m in read(self.DATA, fin, self.DATA)] == ["ACK", "FIN|ACK"]

    def test_a_record_handed_over_does_not_grow(self):
        merger = PacketMerger()
        merger.add_frame(bytes(self.DATA), T0)
        (first,) = merger.drain(10)
        merger.add_frame(bytes(self.DATA), T0 + 0.1)
        (second,) = merger.drain(10)
        assert (first.packets, second.packets) == (1, 1)

    def test_drain_is_bounded_and_keeps_the_overflow(self):
        merger = PacketMerger()
        for i in range(5):
            merger.add_frame(bytes(OUT / ARP(psrc=LAN)), T0 + i)
        assert [m.ts - T0 for m in merger.drain(2)] == [0, 1]
        assert merger.drain(0) == []
        assert [m.ts - T0 for m in merger.drain(10)] == [2, 3, 4]

    def test_a_full_queue_counts_what_it_drops(self):
        merger = PacketMerger(max_records=2)
        for i in range(5):
            merger.add_frame(bytes(OUT / ARP(psrc=LAN)), T0 + i)
        assert (len(merger), merger.dropped) == (2, 3)


class TestSource:
    def test_a_missing_interface_is_retried(self, monkeypatch):
        """SentryPi starts capture before it creates the bridge."""
        monkeypatch.setattr(capture, "RETRY_S", 0.01)
        attempts = []

        class Ring:
            def __init__(self, interface):
                attempts.append(interface)
                if len(attempts) < 3:
                    raise OSError(19, "No such device")

            def read_block(self, _timeout_s):
                time.sleep(0.01)

            def new_counts(self):
                return 0, 0

            def close(self):
                pass

        monkeypatch.setattr(capture, "_Ring", Ring)
        monkeypatch.setattr(socket, "AF_PACKET", 17, raising=False)
        source = BridgeCapture("br0")
        source.start()
        try:
            deadline = time.monotonic() + 5
            while (len(attempts) < 3 or source.error) and time.monotonic() < deadline:
                time.sleep(0.01)
            assert source.status()["capturing"] is True
        finally:
            source.stop()
        assert source.running is False

    def test_what_was_lost_and_why_reaches_the_status(self, monkeypatch):
        """Kernel drops, queue drops and a failed interface are counted, also across a reopen."""
        monkeypatch.setattr(capture, "RETRY_S", 0.01)
        frame = bytes(OUT / ARP(psrc=LAN, pdst=PEER))
        opened = []

        class Ring:
            def __init__(self, _interface):
                opened.append(self)
                self.blocks = [block_of([(T0, frame, len(frame))] * 5)] if len(opened) == 1 else []

            def read_block(self, _timeout_s):
                if self.blocks:
                    return self.blocks.pop()
                if len(opened) == 1:
                    raise OSError(100, "Network is down")
                time.sleep(0.01)

            def new_counts(self):
                return (12, 7) if self is opened[0] else (0, 0)

            def close(self):
                pass

        monkeypatch.setattr(capture, "_Ring", Ring)
        monkeypatch.setattr(socket, "AF_PACKET", 17, raising=False)
        source = BridgeCapture("eth9", max_records=3)
        source.start()
        try:
            deadline = time.monotonic() + 5
            while (len(opened) < 2 or source.error) and time.monotonic() < deadline:
                time.sleep(0.01)
            status = source.status()
        finally:
            source.stop()
        assert (status["received"], status["packets"]) == (12, 5)
        assert (status["dropped_kernel"], status["dropped_queue"], status["dropped"]) == (7, 2, 9)
        assert status["error"] is None, "it recovered"
        assert "Network is down" in status["last_error"] and status["failures"] == 1
        assert status["link"] == "missing"
        assert source.status()["state"] == "stopped"

    def test_other_systems_are_told_it_needs_linux(self, monkeypatch):
        monkeypatch.delattr(socket, "AF_PACKET", raising=False)
        with pytest.raises(HalUnavailable, match="Linux"):
            BridgeCapture().start()

    def test_dropped_packets_reach_the_status_and_the_log(self, application, caplog):
        application.hal.packet_source.dropped = 7
        application._report_capture_drops()  # noqa: SLF001
        application._report_capture_drops()  # noqa: SLF001
        assert caplog.text.count("7 packets not analysed") == 1
        assert application.status()["capture"]["capturing"] is True


@pytest.mark.lab
def test_real_interface():
    """A real bridge: forwarded frames are seen, and capture survives losing the bridge."""
    def ip(*args):
        subprocess.run(["ip", *args], check=True)

    def make_bridge():
        ip("link", "add", "sptestbr", "type", "bridge")
        ip("link", "set", "sptest1", "master", "sptestbr")
        for name in ("sptest0", "sptest1", "sptestbr"):
            ip("link", "set", name, "up")
        time.sleep(capture.RETRY_S + 1)

    frame = bytes(OUT / IP(src=LAN, dst=PEER) / UDP(sport=9, dport=99) / Raw(b"x" * 1000))
    source = BridgeCapture("sptestbr")

    def seen_of(count):
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as sender:
            sender.bind(("sptest0", 0))
            for _ in range(count):
                sender.send(frame)
        time.sleep(0.5)
        return sum(m.packets for m in source.drain() if m.dport == 99)

    ip("link", "add", "sptest0", "type", "veth", "peer", "name", "sptest1")
    try:
        source.start()
        make_bridge()
        assert seen_of(5000) == 5000
        ip("link", "del", "sptestbr")
        make_bridge()
        assert source.error is None
        assert seen_of(100) == 100
        assert source.dropped == 0
    finally:
        source.stop()
        subprocess.run(["ip", "link", "del", "sptestbr"], check=False)
        subprocess.run(["ip", "link", "del", "sptest0"], check=False)
