"""M02 — hardware abstraction contracts (D-01, D-02).

The application's only coupling to hardware. ``Ports and adapters``: business logic
depends on these Protocols, never on Scapy, ``subprocess``, ``/sys`` or ``nft``.

Acceptance for M02 (file 03): *no module outside ``hal/`` imports Scapy-sniff,
``subprocess`` or touches ``/sys``*. ``tests/unit/test_hal_boundary.py`` enforces it.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any, Protocol, runtime_checkable

# ---------------------------------------------------------------------------
# Value objects crossing the boundary
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class PacketMeta:
    """Metadata extracted from one frame. Payload bytes never leave the HAL.

    Live capture merges the packets one conversation sends within a second: ``packets``
    says how many this stands for, ``length`` is their total and ``ts`` the first one's
    time. Connection setup and teardown, DNS and ARP are never merged.
    """

    ts: float
    src_mac: str
    dst_mac: str
    src_ip: str | None = None
    dst_ip: str | None = None
    proto: str = "ip"
    sport: int | None = None
    dport: int | None = None
    length: int = 0
    is_outbound: bool = True
    # TCP flag names joined by "|": "SYN", "SYN|ACK", "RST|ACK". Every HAL must use the
    # names; ``tcp_flag_names`` converts the usual one-letter form.
    flags: str = ""
    dns_name: str | None = None      # queried name when proto == "dns"
    packets: int = 1
    largest: int = 0                 # biggest single packet; 0 = not merged, see ``length``

    @property
    def dst_is_external(self) -> bool:
        """True when the destination is a routable, globally reachable address.

        Parsed with ``ipaddress`` rather than string prefixes: a prefix check
        misclassified every 172.0.0.0/8 address as private (172.16/12 is private,
        172.32/12 is not) and treated carrier-grade NAT (100.64/10) as public.
        """
        return is_global_address(self.dst_ip)

    @property
    def largest_packet(self) -> int:
        return self.largest or self.length

    def has_flag(self, name: str) -> bool:
        return name in self.flags.split("|")

    @property
    def opens_connection(self) -> bool:
        """The first packet of a TCP connection. A SYN|ACK is the *answer* to one."""
        return self.has_flag("SYN") and not self.has_flag("ACK")


_TCP_FLAG_NAMES = {
    "F": "FIN", "S": "SYN", "R": "RST", "P": "PSH", "A": "ACK", "U": "URG", "E": "ECE", "C": "CWR",
}


def tcp_flag_names(letters: str) -> str:
    """Flag letters ("SA") as the names ``PacketMeta.flags`` carries ("SYN|ACK")."""
    return "|".join(_TCP_FLAG_NAMES[c] for c in letters if c in _TCP_FLAG_NAMES)


@lru_cache(maxsize=65536)
def is_global_address(value: str | None) -> bool:
    """True for a routable public IP, False for private/loopback/link-local/reserved."""
    if not value:
        return False
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return False
    return addr.is_global and not addr.is_multicast


@lru_cache(maxsize=65536)
def is_local_address(value: str | None) -> bool:
    """True for an address that belongs to the home network side of the bridge."""
    if not value:
        return False
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return False
    return addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_unspecified


@dataclass(frozen=True, slots=True)
class ServiceAnnouncement:
    """What a device says about itself: mDNS, SSDP or DHCP, normalised (M05).

    ``raw`` may carry ``vendor``, ``class`` and ``vendor_class`` (DHCP option 60).
    """

    kind: str            # mdns | ssdp | dhcp
    mac: str | None
    ip: str | None
    hostname: str | None = None
    service: str | None = None
    model: str | None = None
    firmware: str | None = None
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class HealthReading:
    cpu_temp_c: float | None  # None: this machine has no sensor, such as a virtual one
    throttled: bool
    throttled_flags: int
    disk_used_pct: float
    fan_rpm: int | None
    uptime_s: float
    load_avg: float


@dataclass(frozen=True, slots=True)
class BridgeState:
    name: str
    exists: bool
    member_interfaces: list[str]
    has_ip: bool
    detail: str = ""


# ---------------------------------------------------------------------------
# Ports
# ---------------------------------------------------------------------------


@runtime_checkable
class PacketSource(Protocol):
    """Yields frame metadata from the bridge (real: AF_PACKET; mock: pcap/generator)."""

    def frames(self) -> Iterator[PacketMeta]: ...

    def start(self) -> None: ...

    def stop(self) -> None: ...

    @property
    def running(self) -> bool: ...


@runtime_checkable
class BridgeController(Protocol):
    """Transparent L2 bridge + firewall effects (FR-01, FR-02, FR-21)."""

    def create(self, wan_if: str, lan_if: str) -> None: ...

    def verify(self, timeout_s: int = 90) -> bool: ...

    def remove(self) -> None: ...

    def state(self) -> BridgeState: ...

    def load_ruleset(self, path: str) -> None: ...

    def block_mac(self, mac: str) -> None: ...

    def unblock_mac(self, mac: str) -> None: ...

    def block_ip(self, ip: str) -> None: ...

    def unblock_ip(self, ip: str) -> None: ...

    def rate_limit(self, ip: str, kbps: int) -> None: ...

    def unrate_limit(self, ip: str) -> None: ...

    def dns_block(self, domain: str) -> None: ...

    def unblock_dns(self, domain: str) -> None: ...

    def list_rules(self) -> list[dict[str, Any]]: ...

    def active_blocks(self) -> set[tuple[str, str]]:
        """(action, target) of everything in force now, read back. Raises when it cannot tell."""
        ...


@runtime_checkable
class SystemHealth(Protocol):
    """Thermals, disk, throttling, self-protection status (M19, NFR-07)."""

    def read(self) -> HealthReading: ...

    def disk_used_pct(self, path: str | None = None) -> float: ...

    def boot_is_read_only(self) -> bool | None: ...

    def luks_status(self) -> dict[str, Any] | None: ...

    def process_running(self, name: str) -> bool | None:
        """Whether a process with this command name runs; None where that cannot be seen."""
        ...

    def service_state(self, name: str) -> dict[str, str] | None:
        """What the service manager says about a service; None without one, or without the service."""
        ...

    def program_version(self, program: str, flag: str) -> dict[str, str | None] | None:
        """``{"version": "8.0.3"}``; the version is None when the program is not installed, and
        empty when it does not say. None where that cannot be seen."""
        ...


@runtime_checkable
class Watchdog(Protocol):
    """systemd notify + the 90 s bridge-verification timer (FR-02)."""

    def arm(self, timeout_s: int, on_expire: Any) -> None: ...

    def disarm(self) -> None: ...

    def notify_ready(self) -> None: ...

    def notify_watchdog(self) -> None: ...

    @property
    def armed(self) -> bool: ...


@runtime_checkable
class DeviceIdentity(Protocol):
    """Who this appliance is: a stable serial (FR-22), its host name and its own MACs."""

    def serial(self) -> str: ...

    def hostname(self) -> str | None: ...

    def own_macs(self) -> set[str]:
        """MAC addresses of this machine's network interfaces, upper case."""
        ...

    def own_ips(self) -> set[str]:
        """IPv4 addresses of this machine."""
        ...

    def gateway_ips(self) -> set[str]:
        """IPv4 default gateways of this machine; empty when it has none."""
        ...


@runtime_checkable
class AccessPointController(Protocol):
    """AP mode for onboarding Scenario B (FR-04)."""

    def start_ap(self, ssid: str, password: str | None = None) -> None: ...

    def stop_ap(self) -> None: ...

    def status(self) -> str: ...


@runtime_checkable
class NetworkScanner(Protocol):
    """Active scan primitive used by M06 — mockable so fragile devices are never hit.

    ``stop_when(ip)`` says why a scan of ``ip`` must end now, or None. A driver asks it before it
    starts and about twice a second while it runs, and raises ``HalCancelled``.
    """

    stop_when: Callable[[str], str | None]

    def syn_scan(self, ip: str, ports: list[int], timeout_s: float = 30) -> dict[str, Any]: ...


# ---------------------------------------------------------------------------
# Aggregate
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class HalBundle:
    """Everything the application receives, whichever mode is active."""

    mode: str
    packet_source: PacketSource
    bridge: BridgeController
    health: SystemHealth
    watchdog: Watchdog
    identity: DeviceIdentity
    access_point: AccessPointController
    scanner: NetworkScanner
    profile: dict[str, Any] = field(default_factory=dict)

    def describe(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "profile": self.profile.get("profile"),
            "interfaces": self.profile.get("bridge", {}),
            "capabilities": {
                "kernel_bridge": self.mode in {"lab", "real"},
                "real_capture": self.mode in {"lab", "real"},
                "real_scan": self.mode in {"lab", "real"},
                "themals": self.mode == "real",
            },
        }
