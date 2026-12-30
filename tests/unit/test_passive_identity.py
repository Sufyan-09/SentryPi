"""DHCP, mDNS and SSDP: what is read from them, and that nothing a device sends can break it."""

from __future__ import annotations

import random

import pytest
from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Dot1Q, Ether
from scapy.packet import Raw

from sentrypi.core.models import DeviceClass
from sentrypi.hal.real.capture import MAX_IDENTITIES, PacketMerger
from sentrypi.services.discovery.classify import from_identity

MAC, IP_ = "08:00:27:AA:AA:11", "10.10.10.11"
GROUP = "ff:ff:ff:ff:ff:ff"


def announced(*packets):
    merger = PacketMerger()
    for p in packets:
        merger.add_frame(bytes(p), 0.0)
    return merger.drain_identities()


def dhcp_request(*options, chaddr=MAC, src=MAC):
    return (Ether(src=src, dst=GROUP) / IP(src="0.0.0.0", dst="255.255.255.255") / UDP(sport=68, dport=67)
            / BOOTP(chaddr=bytes.fromhex(chaddr.replace(":", ""))) / DHCP(options=[("message-type", 3), *options, "end"]))


def mdns(*answers, src_ip=IP_, qr=1):
    return (Ether(src=MAC, dst="01:00:5e:00:00:fb") / IP(src=src_ip, dst="224.0.0.251") / UDP(sport=5353, dport=5353)
            / DNS(id=0, qr=qr, qd=[] if qr else [DNSQR(qname="_ipp._tcp.local", qtype="PTR")], an=list(answers)))


def ssdp(text):
    return (Ether(src=MAC, dst="01:00:5e:7f:ff:fa") / IP(src=IP_, dst="239.255.255.250") / UDP(sport=1900, dport=1900)
            / Raw(text.replace("\n", "\r\n").encode()))


HOST = DNSRR(rrname="front-camera.local", type="A", rdata=IP_)
SERVICE = DNSRR(rrname="_rtsp._tcp.local", type="PTR", rdata="Front._rtsp._tcp.local")


class TestDhcp:
    def test_the_host_name_and_vendor_belong_to_the_sender(self):
        (found,) = announced(dhcp_request(("hostname", b"front-camera"), ("vendor_class_id", b"MSFT 5.0")))
        assert (found.mac, found.hostname, found.raw) == (MAC, "front-camera", {"vendor_class": "MSFT 5.0"})

    def test_a_request_naming_another_client_is_ignored(self):
        """A relay looks the same as a device speaking for another, so neither is believed."""
        assert announced(dhcp_request(("hostname", b"laptop"), src="08:00:27:aa:aa:66")) == []

    def test_a_reply_marks_the_server(self):
        reply = (Ether(src=MAC, dst=GROUP) / IP(src=IP_, dst="255.255.255.255") / UDP(sport=67, dport=68)
                 / BOOTP(op=2) / DHCP(options=[("message-type", 5), "end"]))
        assert [(a.mac, a.service) for a in announced(reply)] == [(MAC, "dhcp-server")]

    def test_a_vlan_tag_changes_nothing(self):
        frame = dhcp_request(("hostname", b"front-camera"))
        tagged = Ether(src=MAC, dst=GROUP) / Dot1Q(vlan=5) / frame[IP]
        assert announced(tagged)[0].hostname == "front-camera"

    def test_control_characters_and_length_are_cleaned(self):
        (found,) = announced(dhcp_request(("hostname", b"cam\x00\x1b[31m\nera" + b"x" * 200)))
        assert found.hostname.isprintable() and len(found.hostname) == 64


class TestMdns:
    def test_name_service_and_model(self):
        model = DNSRR(rrname="Front._rtsp._tcp.local", type="TXT", rdata=[b"md=CamPro 2", b"manufacturer=Acme"])
        (found,) = announced(mdns(SERVICE, HOST, model))
        assert (found.hostname, found.service, found.model, found.raw) == (
            "front-camera", "_rtsp._tcp", "CamPro 2", {"vendor": "Acme"})

    def test_another_devices_records_repeated_by_a_reflector_are_ignored(self):
        assert announced(mdns(SERVICE, HOST, src_ip="10.10.10.1")) == []

    def test_a_question_says_nothing_about_the_sender(self):
        assert announced(mdns(qr=0)) == []

    def test_a_pointer_loop_ends(self):
        loop = (Ether(src=MAC, dst=GROUP) / IP(src=IP_, dst="224.0.0.251") / UDP(sport=5353, dport=5353)
                / Raw(b"\0\0\x84\0\0\0\0\1\0\0\0\0" + b"\xc0\x0c" + b"\0" * 10))
        assert announced(loop) == []


class TestSsdp:
    def test_a_device_type_and_server(self):
        (found,) = announced(ssdp(
            "NOTIFY * HTTP/1.1\nHOST: 239.255.255.250:1900\nNTS: ssdp:alive\nSERVER: Linux UPnP/1.0 Acme/2\n"
            "NT: urn:schemas-upnp-org:device:InternetGatewayDevice:1\n\n"))
        assert (found.service, found.raw) == ("upnp:InternetGatewayDevice", {"server": "Linux UPnP/1.0 Acme/2"})

    def test_a_search_and_a_goodbye_are_ignored(self):
        search = ssdp("M-SEARCH * HTTP/1.1\nST: urn:schemas-upnp-org:device:Printer:1\n\n")
        goodbye = ssdp("NOTIFY * HTTP/1.1\nNTS: ssdp:byebye\nNT: urn:schemas-upnp-org:device:Printer:1\n\n")
        assert announced(search, goodbye) == []


def test_damaged_packets_never_raise_and_are_still_counted():
    rng = random.Random(8)
    originals = [bytes(p) for p in (dhcp_request(("hostname", b"front-camera")), mdns(SERVICE, HOST),
                                    ssdp("NOTIFY * HTTP/1.1\nNT: urn:a:device:Printer:1\nSERVER: x\n\n"))]
    merger = PacketMerger()
    for _ in range(4000):
        frame = bytearray(rng.choice(originals))
        for _ in range(rng.randint(1, 8)):
            frame[rng.randrange(42, len(frame))] = rng.randrange(256)
        merger.add_frame(bytes(frame[: rng.randint(42, len(frame))]), 0.0)
        for found in merger.drain_identities():
            for text in (found.hostname, found.model, *found.raw.values()):
                assert text is None or (text.isprintable() and len(text) <= 64)
    assert merger.packets == 4000
    assert len(merger) + merger.malformed == 4000


def test_a_flood_of_announcements_is_bounded():
    merger = PacketMerger()
    frame = bytes(dhcp_request(("hostname", b"front-camera")))
    for _ in range(MAX_IDENTITIES + 500):
        merger.add_frame(frame, 0.0)
    assert len(merger.drain_identities()) == MAX_IDENTITIES


class TestNamesAndWeakServices:
    """DEV-16D: what the evaluation with 31 common products showed."""

    @pytest.mark.parametrize(("name", "expected"), [
        ("Annas-MacBook-Air", DeviceClass.COMPUTER), ("OpenWrt", DeviceClass.ROUTER),
        ("HueBulb7", DeviceClass.IOT), ("front-door-camera", DeviceClass.CAMERA), ("AppleTV", DeviceClass.TV),
    ])
    def test_a_name_in_mixed_case_is_read_both_ways(self, name, expected):
        assert from_identity(hostname=name).device_class is expected

    def test_airplay_audio_is_only_a_hint(self):
        """Apple TVs and receivers offer it as well as speakers do."""
        services = ["_airplay._tcp", "_raop._tcp"]
        assert from_identity(services=services, model="AppleTV11,1").device_class is DeviceClass.TV
        alone = from_identity(services=services)
        assert (alone.device_class, alone.source) == (DeviceClass.SPEAKER, "hint")

    @pytest.mark.parametrize("known", [
        {}, {"hostname": "living-room"}, {"vendor": "Google, Inc.", "services": ["_googlecast._tcp", "_http._tcp"]},
        {"vendor": "TP-Link Systems Inc", "hostname": "C200"},
    ])
    def test_without_evidence_nothing_is_claimed(self, known):
        assert from_identity(**known) is None
