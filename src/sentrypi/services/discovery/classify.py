"""What kind of device this is, worked out from passive evidence (M05).

Each kind of evidence has a rank. A class is replaced only by evidence of a higher rank, so
a device does not flip between classes, and a guess from its vendor gives way to what it is
seen doing. No evidence means "unknown": a virtual machine with a plain name and a virtual
network card really cannot be told apart from any other.

Names and announcements are written by the device and can be faked, so a class describes a
device and never clears it of suspicion.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Collection
from dataclasses import dataclass, field

from sentrypi.core.models import Device, DeviceClass
from sentrypi.hal.interfaces import PacketMeta, is_global_address, is_local_address

C = DeviceClass

#: Weakest first. A class without a source was declared, and outranks them all.
RANK = {source: rank for rank, source in enumerate(
    ("hint", "vendor", "mqtt", "dhcp", "port", "hostname", "service", "gateway", "appliance"), start=1)}


@dataclass(frozen=True, slots=True)
class Verdict:
    device_class: DeviceClass
    source: str
    reason: str


# Announced service types, mDNS then UPnP ("upnp:" is added by the capture driver). Services
# that many kinds of device offer (_http._tcp, _ssh._tcp, _airplay._tcp) prove nothing.
_SERVICES: dict[str, DeviceClass] = {
    "_ipp._tcp": C.PRINTER, "_ipps._tcp": C.PRINTER, "_printer._tcp": C.PRINTER,
    "_pdl-datastream._tcp": C.PRINTER, "_scanner._tcp": C.PRINTER, "_uscan._tcp": C.PRINTER,
    "_rtsp._tcp": C.CAMERA, "_onvif._tcp": C.CAMERA, "_axis-video._tcp": C.CAMERA,
    "_sonos._tcp": C.SPEAKER, "_spotify-connect._tcp": C.SPEAKER,
    "_androidtvremote2._tcp": C.TV, "_roku-rcp._tcp": C.TV,
    "_hap._tcp": C.IOT, "_hap._udp": C.IOT, "_matter._tcp": C.IOT, "_hue._tcp": C.IOT,
    "_esphomelib._tcp": C.IOT, "_shelly._tcp": C.IOT, "_miio._udp": C.IOT,
    "_apple-mobdev2._tcp": C.PHONE, "_workstation._tcp": C.COMPUTER,
    "upnp:internetgatewaydevice": C.ROUTER, "upnp:printer": C.PRINTER,
    "upnp:digitalsecuritycamera": C.CAMERA, "upnp:mediarenderer": C.TV,
}

# AirPlay audio is offered by speakers, but by Apple TVs and receivers too: it only counts when
# neither a name nor a model says better.
_WEAK_SERVICES: dict[str, DeviceClass] = {"_raop._tcp": C.SPEAKER}

# Whole words of a host name or model: "front-door-camera", "HueBulb7".
_WORDS: dict[DeviceClass, frozenset[str]] = {
    C.CAMERA: frozenset({"camera", "cam", "ipcam", "webcam", "doorbell", "nvr", "dvr"}),
    C.IOT: frozenset({
        "bulb", "lamp", "light", "sensor", "thermostat", "plug", "smartplug", "socket", "switchbot",
        "tasmota", "shelly", "sonoff", "esphome", "esp", "esp32", "esp8266", "tuya", "zigbee",
    }),
    C.PRINTER: frozenset({"printer", "laserjet", "officejet", "deskjet", "ecotank"}),
    C.TV: frozenset({"tv", "appletv", "chromecast", "roku", "firetv", "bravia"}),
    C.SPEAKER: frozenset({"speaker", "sonos", "homepod", "echo", "soundbar"}),
    C.NAS: frozenset({"nas", "diskstation", "synology", "qnap", "truenas"}),
    C.ROUTER: frozenset({"router", "gateway", "openwrt", "mikrotik", "routeros", "opnsense", "pfsense"}),
    C.PHONE: frozenset({"iphone", "android", "pixel", "galaxy", "phone"}),
    C.COMPUTER: frozenset({"laptop", "desktop", "macbook", "imac", "pc", "workstation", "thinkpad"}),
}

_VENDORS: tuple[tuple[str, DeviceClass], ...] = (
    ("espressif", C.IOT), ("tuya", C.IOT), ("shelly", C.IOT), ("sonoff", C.IOT),
    ("signify", C.IOT), ("hikvision", C.CAMERA), ("dahua", C.CAMERA), ("synology", C.NAS),
    ("qnap", C.NAS), ("sonos", C.SPEAKER), ("roku", C.TV),
)

# Ports a device answers on that name its job, and the packets it must send from one first.
_SERVED_PORTS = {554: (C.CAMERA, "video (RTSP)"), 9100: (C.PRINTER, "printing"),
                 631: (C.PRINTER, "printing (IPP)"), 515: (C.PRINTER, "printing (LPD)")}
_MQTT_PORTS = frozenset({1883, 8883})
MIN_PACKETS = 10


def _words(text: str) -> set[str]:
    # "HueBulb7" is two words, "MacBook" and "OpenWrt" are one: look for both readings.
    spaced = re.sub(r"([a-z])([A-Z])", r"\1 \2", text)
    return {word for part in re.split(r"[^A-Za-z0-9]+", f"{text} {spaced}")
            for word in (part.lower(), part.lower().rstrip("0123456789")) if word}


def _from_text(text: str | None) -> tuple[DeviceClass, str] | None:
    words = _words(text or "")
    for device_class, known in _WORDS.items():
        hit = sorted(words & known)
        if hit:
            return device_class, hit[0]
    return None


def from_identity(
    *, vendor: str | None = None, hostname: str | None = None, model: str | None = None,
    services: Collection[str] = (), vendor_class: str | None = None,
) -> Verdict | None:
    """The best class for what a device says about itself."""
    for service in services:
        device_class = _SERVICES.get(service.lower())
        if device_class is not None:
            return Verdict(device_class, "service", f"announces the service {service}")
    for label, text in (("host name", hostname), ("model", model)):
        found = _from_text(text)
        if found is not None:
            return Verdict(found[0], "hostname", f"its {label} is {text!r}")
    hint = (vendor_class or "").lower()
    if hint.startswith("msft"):
        return Verdict(C.COMPUTER, "dhcp", "identifies as Windows when it asks for an address")
    if hint.startswith("android-dhcp"):
        return Verdict(C.PHONE, "dhcp", "identifies as Android when it asks for an address")
    for name, device_class in _VENDORS:
        if vendor and name in vendor.lower():
            return Verdict(device_class, "vendor", f"its network card is made by {vendor}")
    for service in services:
        device_class = _WEAK_SERVICES.get(service.lower())
        if device_class is not None:
            return Verdict(device_class, "hint", f"announces the service {service}")
    return None


def outranks(verdict: Verdict, device: Device) -> bool:
    if device.device_class is DeviceClass.UNKNOWN:
        return True
    if device.class_source is None:
        return False  # declared, not worked out
    return RANK[verdict.source] > RANK.get(device.class_source, 0)


@dataclass(slots=True)
class _Role:
    forwarded: int = 0          # packets other devices sent through it to the internet
    delivered: int = 0          # packets from the internet it handed on
    served: dict[int, int] = field(default_factory=dict)
    mqtt: int = 0
    reported: set[str] = field(default_factory=set)


class RoleTracker:
    """What devices are seen doing. Keyed by MAC; one small record per device."""

    def __init__(self, max_devices: int = 5000) -> None:
        self.max_devices = max_devices
        self._roles: dict[str, _Role] = defaultdict(_Role)

    def observe(self, meta: PacketMeta) -> list[tuple[str, Verdict]]:
        """New conclusions from one packet, each reported once."""
        if len(self._roles) >= self.max_devices:
            self._roles.clear()
        out: list[tuple[str, Verdict]] = []
        if meta.is_outbound and is_global_address(meta.dst_ip):
            self._roles[meta.dst_mac].forwarded += meta.packets
            self._gateway(meta.dst_mac, out)
        elif not meta.is_outbound and is_global_address(meta.src_ip):
            self._roles[meta.src_mac].delivered += meta.packets
            self._gateway(meta.src_mac, out)
        if meta.proto != "tcp" or not is_local_address(meta.src_ip) or meta.has_flag("RST"):
            return out
        if meta.sport in _SERVED_PORTS:
            role = self._roles[meta.src_mac]
            count = role.served[meta.sport] = role.served.get(meta.sport, 0) + meta.packets
            if count >= MIN_PACKETS:
                device_class, what = _SERVED_PORTS[meta.sport]
                self._report(meta.src_mac, role, out,
                             Verdict(device_class, "port", f"serves {what} on port {meta.sport}"))
        if meta.dport in _MQTT_PORTS and not meta.has_flag("SYN"):  # a port scan sends only SYNs
            role = self._roles[meta.src_mac]
            role.mqtt += meta.packets
            if role.mqtt >= MIN_PACKETS:
                self._report(meta.src_mac, role, out, Verdict(
                    C.IOT, "mqtt", f"sends to port {meta.dport}, used by smart-home devices (MQTT)"))
        return out

    def _gateway(self, mac: str, out: list[tuple[str, Verdict]]) -> None:
        role = self._roles[mac]
        # Both directions: sending packets with a public source address is easy to fake alone.
        if role.forwarded >= MIN_PACKETS and role.delivered >= MIN_PACKETS:
            self._report(mac, role, out, Verdict(
                C.ROUTER, "gateway", "carries other devices' traffic to and from the internet"))

    @staticmethod
    def _report(mac: str, role: _Role, out: list[tuple[str, Verdict]], verdict: Verdict) -> None:
        if verdict.source not in role.reported:
            role.reported.add(verdict.source)
            out.append((mac, verdict))

    def reset(self) -> None:
        self._roles.clear()
