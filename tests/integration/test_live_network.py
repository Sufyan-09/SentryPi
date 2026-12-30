"""Six devices on a real bridge, watched by the real driver: ``pytest -m lab`` as root.

The bridge stands for the shared segment of a home lab. Every device is one end of a veth
pair and sends real frames through the kernel; SentryPi listens on the bridge without being
in the path (topology "passive"), with the hardware layer it uses on a Raspberry Pi. No
scenario and no simulated value is involved. Needs Linux, root and iproute2.
"""

from __future__ import annotations

import socket
import subprocess
import time
from contextlib import ExitStack
from pathlib import Path

import pytest
from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.dns import DNS, DNSRR
from scapy.layers.inet import IP, TCP, UDP, fragment
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Dot1Q, Ether
from scapy.packet import Raw

from sentrypi.context import Application
from sentrypi.hal.real import capture
from sentrypi.services.capture import visibility

pytestmark = pytest.mark.lab

BRIDGE = "sptestseg"
DEVICES = {  # name: (last MAC byte, address)
    "router": (0x01, "10.10.10.1"), "camera": (0x11, "10.10.10.11"), "sensor": (0x12, "10.10.10.12"),
    "plug": (0x13, "10.10.10.13"), "broker": (0x20, "10.10.10.20"), "desktop": (0x30, "10.10.10.30"),
}
WEB = "93.184.216.34"
IP6TABLES = Path("/proc/sys/net/bridge/bridge-nf-call-ip6tables")


def mac(name):
    return f"08:00:27:aa:aa:{DEVICES[name][0]:02x}"


def ip(name):
    return DEVICES[name][1]


def run(*args):
    subprocess.run(["ip", *args], check=True)


class Segment:
    """Sends frames from a device's own network card."""

    def __init__(self, stack: ExitStack) -> None:
        run("link", "add", BRIDGE, "type", "bridge")
        stack.callback(subprocess.run, ["ip", "link", "del", BRIDGE], check=False)
        run("link", "set", BRIDGE, "up")
        # A kernel without IPv6 drops it on every bridge when bridged packets go through
        # ip6tables, which would test this machine's settings rather than SentryPi.
        if IP6TABLES.exists() and (before := IP6TABLES.read_text()).strip() != "0":
            IP6TABLES.write_text("0")
            stack.callback(IP6TABLES.write_text, before)
        self.sockets = {}
        for i, name in enumerate(DEVICES):
            run("link", "add", f"spt{i}", "type", "veth", "peer", "name", f"spt{i}b")
            stack.callback(subprocess.run, ["ip", "link", "del", f"spt{i}"], check=False)
            run("link", "set", f"spt{i}b", "master", BRIDGE)
            run("link", "set", f"spt{i}b", "up")
            run("link", "set", f"spt{i}", "up")
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
            stack.callback(sock.close)
            sock.bind((f"spt{i}", 0))
            self.sockets[name] = sock

    def send(self, name, *frames):
        for frame in frames:
            self.sockets[name].send(bytes(frame))


@pytest.fixture
def segment(settings):
    with ExitStack() as stack:
        net = Segment(stack)
        live = settings.model_copy(update={"hal": "real", "topology": "passive", "capture_interface": BRIDGE})
        net.app = Application(live, notify=False)
        stack.callback(net.app.stop)
        net.app.give_consent(actor="owner")
        net.app.start()
        time.sleep(capture.RETRY_S + 0.5)
        yield net


def tick(app, wait=0.4):
    time.sleep(wait)
    return app.tick()


def to(src, dst, *, dst_ip=None, src_ip=None):
    return Ether(src=mac(src), dst=mac(dst)) / IP(src=src_ip or ip(src), dst=dst_ip or ip(dst))


def arp(name):
    return Ether(src=mac(name), dst="ff:ff:ff:ff:ff:ff") / ARP(hwsrc=mac(name), psrc=ip(name), pdst=ip("router"))


def dhcp(name, hostname):
    return (Ether(src=mac(name), dst="ff:ff:ff:ff:ff:ff") / IP(src="0.0.0.0", dst="255.255.255.255")
            / UDP(sport=68, dport=67) / BOOTP(chaddr=bytes.fromhex(mac(name).replace(":", "")))
            / DHCP(options=[("message-type", 3), ("hostname", hostname), "end"]))


def test_six_real_devices(segment):
    app = segment.app
    source = app.hal.packet_source
    status = app.capture_status()
    assert (status["interface"], status["error"], status["simulated"]) == (BRIDGE, None, False)
    assert app.devices.count() == 0, "nothing exists before a device sends something"

    # They join: each asks for an address, or announces the one it has.
    segment.send("camera", dhcp("camera", b"front-door-camera"))
    for name in DEVICES:
        segment.send(name, arp(name))
    # MQTT telemetry, a video stream, web traffic through the router and its answers.
    segment.send("sensor", *[to("sensor", "broker") / TCP(sport=50001, dport=1883, flags="PA") / Raw(b"t=21") for _ in range(20)])
    segment.send("camera", *[to("camera", "desktop") / TCP(sport=554, dport=50002, flags="PA") / Raw(b"v" * 900) for _ in range(200)])
    segment.send("desktop", to("desktop", "router", dst_ip=WEB) / TCP(sport=50003, dport=443, flags="S"),
                 *[to("desktop", "router", dst_ip=WEB) / TCP(sport=50003, dport=443, flags="A") for _ in range(80)])
    segment.send("router", *[to("router", "desktop", src_ip=WEB) / TCP(sport=443, dport=50003, flags="A") for _ in range(80)])
    tick(app)

    devices = {d.mac.lower(): d for d in app.devices.list()}
    found = {name: devices[mac(name)] for name in DEVICES}
    assert {name: d.ip for name, d in found.items()} == {name: ip(name) for name in DEVICES}
    assert {name: d.device_class.value for name, d in found.items()} == {
        "router": "router", "camera": "camera", "sensor": "iot",
        "plug": "unknown", "broker": "unknown", "desktop": "unknown"}
    assert found["camera"].hostname == "front-door-camera"

    fired = {a.rule_id for a in app.alerts.list(limit=200)}
    assert "SR-05" in fired, "new devices are reported, also one that asked for an address first"
    assert "SR-08" not in fired, "80 packets of one connection"

    time.sleep(1.6)  # the kernel's counters are read once a second
    tick(app)
    counts = app.capture_status()
    ours = 1 + 6 + 20 + 200 + 81 + 80
    assert counts["received"] >= ours and counts["dropped"] == 0
    assert counts["packets"] == counts["analysed"] + counts["unsupported"], "everything is accounted for"
    assert counts["malformed"] == 0
    camera = app.traffic.device(found["camera"].device_id, app.clock.now())
    assert camera["packets_out"] == 202 and camera["bytes_out"] > 200 * 900
    assert camera["services"][0]["port"] == 554

    # last_seen follows the device's own traffic; nobody else's moves it.
    app.discovery.flush_activity(app.clock.now(), force=True)
    before = {name: app.devices.get(d.device_id) for name, d in found.items()}
    time.sleep(1.1)
    segment.send("plug", arp("plug"))
    segment.send("router", to("router", "sensor") / UDP(sport=9, dport=9))
    tick(app)
    app.discovery.flush_activity(app.clock.now(), force=True)
    after = {name: app.devices.get(d.device_id) for name, d in found.items()}
    assert after["plug"].last_seen > before["plug"].last_seen + 1
    assert after["sensor"].last_seen == before["sensor"].last_seen
    assert all(after[n].first_seen == before[n].first_seen for n in DEVICES)

    # The cable is pulled, then put back.
    run("link", "set", BRIDGE, "down")
    time.sleep(1)
    status = source.status()
    assert status["state"] == "error" and status["error"], "a failed interface is not reported as quiet"
    run("link", "set", BRIDGE, "up")
    time.sleep(capture.RETRY_S + 1)
    assert source.status()["error"] is None and source.status()["failures"] >= 1


def test_the_kernel_filter(segment):
    """Announcements arrive whole; other frames are cut to their headers; the rest is only counted."""
    source = segment.app.hal.packet_source
    kept: list[tuple[int, int]] = []
    add_block = source.merger.add_block

    def spy(block):
        _status, count, at, _used = capture._BLOCK.unpack_from(block)  # noqa: SLF001
        for _ in range(count):
            following, _s, _n, captured, length, _state, _mac = capture._PACKET.unpack_from(block, at)  # noqa: SLF001
            kept.append((captured, length))
            at += following
        add_block(block)

    source.merger.add_block = spy
    big = Raw(b"\0" * 1000)
    base = to("plug", "broker")
    whole = [base / UDP(sport=s, dport=d) / big for s, d in ((68, 67), (67, 68), (5353, 5353), (40000, 1900), (1900, 40000))]
    whole.append(Ether(src=mac("plug"), dst=mac("broker"))
                 / IP(src=ip("plug"), dst=ip("broker"), options=b"\x01" * 8) / UDP(sport=5353, dport=5353) / big)
    cut = [base / TCP(sport=68, dport=1900) / big, base / UDP(sport=40000, dport=53) / big,
           Ether(src=mac("plug"), dst=mac("broker")) / Dot1Q(vlan=3) / base[IP] / UDP(sport=1, dport=2) / big]
    # The second half of a fragmented packet has no ports, whatever its first bytes look like.
    second = fragment(base / UDP(sport=1, dport=2) / Raw(b"\x14\xe9" * 1000), fragsize=1000)[1]
    counted = Ether(src=mac("plug"), dst=mac("broker")) / IPv6(src="fe80::13", dst="fe80::20") / UDP(sport=5353, dport=9) / Raw(b"\0" * 900)

    def captured_of(*frames):
        kept.clear()
        segment.send("plug", *frames)
        time.sleep(0.4)
        sizes = {len(bytes(f)) for f in frames}
        return [k for k in kept if k[1] in sizes]

    assert captured_of(*whole) == [(len(bytes(f)), len(bytes(f))) for f in whole]
    # The kernel takes the VLAN tag off before the filter sees the frame.
    lengths = [len(bytes(f)) - 4 * (Dot1Q in f) for f in (*cut, second)]
    assert captured_of(*cut, second) == [(capture.SNAPLEN, length) for length in lengths]
    before = source.merger.unsupported_ipv6
    assert captured_of(counted) == [(capture.COUNT_SNAPLEN, len(bytes(counted)))]
    assert source.merger.unsupported_ipv6 >= before + 1


def test_a_large_announcement_names_the_device(segment):
    answers = [DNSRR(rrname=f"filler-{i}.local", type="TXT", rdata=[b"x" * 60]) for i in range(8)]
    answers += [DNSRR(rrname="_ipp._tcp.local", type="PTR", rdata="Office._ipp._tcp.local"),
                DNSRR(rrname="office.local", type="A", rdata=ip("plug"))]
    segment.send("plug", Ether(src=mac("plug"), dst="01:00:5e:00:00:fb") / IP(src=ip("plug"), dst="224.0.0.251")
                 / UDP(sport=5353, dport=5353) / DNS(qr=1, qd=[], an=answers))
    tick(segment.app)
    device = segment.app.devices.get_by_mac(mac("plug").upper())
    assert (device.hostname, device.device_class.value) == ("office", "printer")


@pytest.mark.parametrize("hub", [True, False], ids=["hub", "switch"])
def test_what_the_position_lets_it_hear(segment, monkeypatch, hub):
    """The same traffic on a shared segment and behind a learning switch, IPv6 included."""
    monkeypatch.setattr(visibility, "SETTLE_S", 0.0)
    if hub:  # forget every address at once: each frame goes to every port, as on a hub
        run("link", "set", BRIDGE, "type", "bridge", "ageing_time", "0")
    else:  # listen on a port of its own instead of on the bridge itself
        run("link", "add", "sptap", "type", "veth", "peer", "name", "sptapb")
        run("link", "set", "sptapb", "master", BRIDGE)
        run("link", "set", "sptapb", "up")
        run("link", "set", "sptap", "up")
        segment.app.stop()
        settings = segment.app.settings.model_copy(update={"capture_interface": "sptap"})
        segment.app = Application(settings, notify=False)
        segment.app.start()
    app = segment.app
    try:
        time.sleep(0.5)
        for name in DEVICES:  # everybody is known to the switch
            segment.send(name, arp(name))
        for _ in range(10):
            for name in ("router", "camera", "sensor", "plug"):
                segment.send(name, arp(name))
        segment.send("camera", *[to("camera", "broker") / TCP(sport=50001, dport=1883, flags="PA") / Raw(b"x") for _ in range(100)])
        segment.send("sensor", *[Ether(src=mac("sensor"), dst=mac("broker")) / IPv6(src="fe80::12", dst="fe80::20")
                                 / UDP(sport=5, dport=6) / Raw(b"x" * 50) for _ in range(40)])
        time.sleep(1.6)
        tick(app)
        status = app.capture_status()
        seen = status["visibility"]
        assert status["state"] == "capturing", "the socket is healthy either way"
        assert status["packets"] == status["analysed"] + status["unsupported"] and status["dropped"] == 0
        assert seen["window"]["group_from_others"] >= 46
        if hub:
            assert (seen["state"], seen["window"]["unicast_third_party"]) == ("third_party_visible", 140)
            assert status["unsupported_ipv6"] >= 40
        else:
            assert (seen["state"], seen["window"]["unicast_third_party"]) == ("limited", 0)
    finally:
        if not hub:
            run("link", "del", "sptap")


def test_real_frames_are_heard_only_with_consent(segment):
    """The capture socket itself is closed by a withdrawal and opened again by a new consent."""
    app = segment.app
    segment.send("camera", arp("camera"))
    tick(app)
    assert app.devices.get_by_mac(mac("camera").upper())
    reader = app.hal.packet_source._thread  # noqa: SLF001
    app.withdraw_consent(actor="owner")
    assert not reader.is_alive(), "the socket is read by nobody"
    segment.send("sensor", arp("sensor"))
    tick(app)
    app.give_consent(actor="owner")
    time.sleep(1)
    segment.send("plug", arp("plug"))
    tick(app)
    assert app.devices.get_by_mac(mac("sensor").upper()) is None, "sent while nobody had agreed"
    assert app.devices.get_by_mac(mac("plug").upper())
