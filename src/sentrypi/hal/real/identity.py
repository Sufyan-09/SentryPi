"""What a device says about itself in DHCP, mDNS and SSDP, read passively (M05).

Nothing is ever sent. These broadcasts are the only place a home device names itself, so
without them every device stays "unknown". Only names leave this module: the host name, the
service types, the vendor string and the model, cleaned and cut to a sane length.

Everything here is written by the device and can be faked. It describes a device; it never
proves one. So an announcement is only ever credited to the hardware address that sent it, and
never carries an IP address: which address a device uses is learned from ARP. A malformed packet raises ``IndexError``, ``struct.error`` or ``ValueError``,
which the caller treats as "said nothing".
"""

from __future__ import annotations

import re
import struct

from sentrypi.hal.interfaces import ServiceAnnouncement

DHCP_PORTS = frozenset({67, 68})
MDNS_PORT = 5353
SSDP_PORT = 1900
IDENTITY_PORTS = DHCP_PORTS | {MDNS_PORT, SSDP_PORT}

MAX_TEXT = 64
#: Most records read from one mDNS packet, and most jumps followed in one name.
MAX_RECORDS = 60
MAX_POINTERS = 10

_DHCP_COOKIE = b"\x63\x82\x53\x63"
_A, _PTR, _TXT, _SRV = 1, 12, 16, 33
_SERVICE = re.compile(r"^_[a-z0-9-]{1,30}\._(?:tcp|udp)$")
_UPNP_TYPE = re.compile(r"^urn:[a-z0-9.-]+:(?:device|service):([a-z0-9_-]+):\d+", re.IGNORECASE)


def _clean(value: bytes | str | None) -> str | None:
    """Printable text on one line, or None."""
    if not value:
        return None
    text = value.decode("utf-8", "replace") if isinstance(value, bytes) else value
    text = " ".join("".join(c if c.isprintable() and c != "\ufffd" else " " for c in text).split())
    return text[:MAX_TEXT] or None


def read_identity(
    frame: bytes, *, src_mac: str, src_ip: str | None, sport: int | None, dport: int | None
) -> list[ServiceAnnouncement]:
    """The announcements in one UDP frame on an identity port."""
    at = 12
    while frame[at : at + 2] in (b"\x81\x00", b"\x88\xa8"):
        at += 4
    at += 2
    payload = frame[at + (frame[at] & 0x0F) * 4 + 8 :]
    if sport in DHCP_PORTS or dport in DHCP_PORTS:
        return _dhcp(payload, src_mac)
    if sport == MDNS_PORT:
        return _mdns(payload, src_mac, src_ip)
    if sport == SSDP_PORT or dport == SSDP_PORT:
        return _ssdp(payload, src_mac)
    return []


# ---------------------------------------------------------------------------- DHCP
def _dhcp(data: bytes, src_mac: str) -> list[ServiceAnnouncement]:
    if data[236:240] != _DHCP_COOKIE or data[1:3] != b"\x01\x06":  # Ethernet, 6-byte address
        return []
    if data[0] == 2:  # a reply: its sender hands out addresses on this network
        return [ServiceAnnouncement(kind="dhcp", mac=src_mac, ip=None, service="dhcp-server")]
    if data[28:34].hex(":").upper() != src_mac.upper():
        # The message names a client other than its sender. That is a relay, or a device
        # speaking for another one, and nothing in the message tells the two apart. Believing
        # it would let any device rename a second one, or keep it "seen" while it is off.
        return []
    options: dict[int, bytes] = {}
    at = 240
    while at < len(data) and data[at] != 255:
        if data[at] == 0:
            at += 1
            continue
        size = data[at + 1]
        value = data[at + 2 : at + 2 + size]
        if len(value) < size:
            break  # cut short; the options read so far are whole
        options.setdefault(data[at], value)
        at += 2 + size
    hostname = _clean(options.get(12) or options.get(81, b"")[3:])
    vendor_class = _clean(options.get(60))
    if not hostname and not vendor_class:
        return []
    return [ServiceAnnouncement(
        kind="dhcp", mac=src_mac, ip=None, hostname=hostname,
        raw={"vendor_class": vendor_class} if vendor_class else {},
    )]


# ---------------------------------------------------------------------------- mDNS
def _name(data: bytes, at: int) -> tuple[str, int]:
    """A DNS name with compression pointers, and the offset after it."""
    labels: list[str] = []
    end: int | None = None
    jumps = 0
    while True:
        size = data[at]
        if size == 0:
            break
        if size & 0xC0 == 0xC0:
            jumps += 1
            if jumps > MAX_POINTERS:
                raise ValueError("name does not end")
            end = end if end is not None else at + 2
            at = (size & 0x3F) << 8 | data[at + 1]
            continue
        if size > 63 or len(labels) > 32:
            raise ValueError("bad name")
        labels.append(data[at + 1 : at + 1 + size].decode("utf-8", "replace"))
        at += 1 + size
    return ".".join(labels), end if end is not None else at + 1


def _mdns(data: bytes, src_mac: str, src_ip: str | None) -> list[ServiceAnnouncement]:
    _id, flags, questions, answers, authority, extra = struct.unpack_from("!6H", data)
    if not flags & 0x8000:
        return []  # a question says what the sender looks for, not what it is
    at = 12
    for _ in range(min(questions, MAX_RECORDS)):
        _asked, at = _name(data, at)
        at += 4
    hostname = model = vendor = None
    services: list[str] = []
    for _ in range(min(answers + authority + extra, MAX_RECORDS)):
        if at >= len(data):
            break
        name, at = _name(data, at)
        kind, _class, _ttl, size = struct.unpack_from("!HHIH", data, at)
        at += 10
        value = data[at : at + size]
        if kind == _PTR:
            # "_http._tcp.local" -> "Kitchen printer._http._tcp.local"
            service = name.lower().removesuffix(".local")
            if _SERVICE.match(service) and service not in services:
                services.append(service)
        elif kind == _A and size == 4 and ".".join(map(str, value)) == src_ip:
            # Only for the sender's own address: a reflector repeats other devices' records.
            hostname = _clean(name.removesuffix(".local"))
        elif kind == _TXT:
            fields = _txt(value)
            model = model or _clean(fields.get("md") or fields.get("model") or fields.get("ty"))
            vendor = vendor or _clean(fields.get("manufacturer") or fields.get("usb_mfg"))
        at += size
    if hostname is None:
        # Services without the sender's own address may be somebody else's, repeated.
        return []
    raw = {"vendor": vendor} if vendor else {}
    return [
        ServiceAnnouncement(kind="mdns", mac=src_mac, ip=None, hostname=hostname,
                            service=service, model=model, raw=raw)
        for service in (*services, *([] if services else [None]))
    ]


def _txt(value: bytes) -> dict[str, str]:
    fields: dict[str, str] = {}
    at = 0
    while at < len(value):
        size = value[at]
        key, equals, text = value[at + 1 : at + 1 + size].partition(b"=")
        if equals:
            fields.setdefault(key.decode("ascii", "replace").lower(), text.decode("utf-8", "replace"))
        at += 1 + size
    return fields


# ---------------------------------------------------------------------------- SSDP
def _ssdp(data: bytes, src_mac: str) -> list[ServiceAnnouncement]:
    lines = data.decode("utf-8", "replace").split("\r\n")
    first = lines[0].upper()
    if not first.startswith(("NOTIFY ", "HTTP/1.1 200")):
        return []  # M-SEARCH: the sender is looking, not announcing
    headers: dict[str, str] = {}
    for line in lines[1:40]:
        key, colon, text = line.partition(":")
        if colon:
            headers.setdefault(key.strip().lower(), text.strip())
    if headers.get("nts", "").lower() == "ssdp:byebye":
        return []
    match = _UPNP_TYPE.match(headers.get("nt") or headers.get("st") or "")
    server = _clean(headers.get("server"))
    if match is None and server is None:
        return []
    return [ServiceAnnouncement(
        kind="ssdp", mac=src_mac, ip=None,
        service=f"upnp:{match.group(1)}" if match else None,
        raw={"server": server} if server else {},
    )]
