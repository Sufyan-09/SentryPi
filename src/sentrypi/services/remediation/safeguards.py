"""What must never be blocked or slowed down: this appliance, the gateway and the owner's list.

Blocking the gateway takes the whole home offline, and blocking the appliance locks the owner
out of the page where they would undo it. ``RemediationService`` asks ``TargetGuard`` when an
action is requested and again just before it is applied. Undoing a block is never refused.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Callable, Iterable

from sentrypi.core.ids import normalise_ip, normalise_mac
from sentrypi.core.models import Device, DeviceClass
from sentrypi.storage.repos import DeviceRepo

#: Names the console is reached by. A block of a parent domain covers them too.
OWN_NAMES = ("sentrypi.local", "localhost")

#: Evidence that makes a device the gateway: it carries other devices' traffic, or the class
#: was recorded without a source. A host name or an announcement is not enough: a compromised
#: device could call itself a router and become impossible to block.
_GATEWAY_EVIDENCE = (None, "gateway")


def parse_targets(value: str) -> frozenset[str]:
    """``"10.10.10.1, AA:BB:CC:DD:EE:FF"`` as normalised addresses. Raises ``ValueError``."""
    return frozenset(
        normalise_mac(item) if ":" in item or "-" in item else normalise_ip(item)
        for item in filter(None, (part.strip() for part in value.split(",")))
    )


def not_a_host(target: str) -> str | None:
    """Why a MAC or IPv4 address does not name one device, or None when it does."""
    if ":" in target:
        first = int(target[:2], 16)
        if first & 1 or target == "00:00:00:00:00:00":
            return f"{target} is a broadcast, multicast or empty address, not a device"
        return None
    addr = ipaddress.IPv4Address(target)
    if addr.is_loopback or addr.is_multicast or addr.is_reserved or addr in ipaddress.ip_network("0.0.0.0/8"):
        return f"{target} is a loopback, broadcast, multicast or reserved address, not a device"
    return None


class TargetGuard:
    """Answers ``guard(action, target)`` with the reason to refuse, or None.

    The sources are read on every call: an interface, a lease or a route can change.
    """

    def __init__(
        self,
        devices: DeviceRepo,
        *,
        own: Callable[[], Iterable[str]] = tuple,
        gateways: Callable[[], Iterable[str]] = tuple,
        listed: Iterable[str] = (),
    ) -> None:
        self.devices = devices
        self.own = own
        self.gateways = gateways
        self.listed = frozenset(listed)

    def __call__(self, action: str, target: str) -> str | None:
        if action == "dns_block":
            if any(name == target or name.endswith(f".{target}") for name in OWN_NAMES):
                return f"{target} covers this SentryPi's own name"
            return None
        wrong = not_a_host(target)
        if wrong is not None:
            return wrong
        devices = self.devices.list(limit=5000)
        if self._covers(self.own(), target, devices):
            return f"{target} is this SentryPi"
        routers = [
            d for d in devices
            if d.device_class is DeviceClass.ROUTER and d.class_source in _GATEWAY_EVIDENCE
        ]
        if self._covers(self.gateways(), target, devices) or (
            routers and target in _addresses(min(routers, key=_first_seen))
        ):
            return f"{target} is the gateway: every device would lose its connection"
        if self._covers(self.listed, target, devices):
            return f"{target} is on the owner's protected list"
        return None

    @staticmethod
    def _covers(protected: Iterable[str], target: str, devices: list[Device]) -> bool:
        """Whether ``target`` is one of these addresses, or the other address of such a device."""
        protected = set(protected)
        if target in protected:
            return True
        if any(d.ip == target and d.mac in protected for d in devices):
            return True
        # Two devices at one protected address: one of them may be posing as the other (ARP
        # spoofing) and must stay blockable. The one that was there first is the real one.
        return any(
            min((d for d in devices if d.ip == ip), key=_first_seen).mac == target
            for ip in {d.ip for d in devices if d.mac == target} & protected
        )


def _addresses(device: Device) -> tuple[str | None, ...]:
    return (device.mac, device.ip)


def _first_seen(device: Device) -> float:
    return device.first_seen
