"""Mock HAL drivers (M02).

Two jobs:

1. Make every business-logic test possible with zero hardware and zero kernel.
2. Make failure testable. ``Faults`` lets a scenario or a test say
   ``bridge.verify=False`` and prove the watchdog rolls back (T-BR-02), or
   ``disk=91`` and prove the prune path runs (T-HL-01).

Every mock records the calls it received, so tests assert on *what the application
asked for* rather than on side effects that a laptop cannot produce.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Iterator
from typing import Any

from sentrypi.core.ids import normalise_ip, normalise_mac
from sentrypi.hal.errors import HalCancelled, HalError, HalUnavailable
from sentrypi.hal.interfaces import (
    BridgeState,
    HealthReading,
    PacketMeta,
    ServiceAnnouncement,
)
from sentrypi.hal.mock.generator import SyntheticTraffic
from sentrypi.sim.scenarios import Scenario


class Faults:
    """Fault injection driven by scenario YAML or test code.

    Accepts ``"bridge.verify=False"`` (boolean) and ``"thermal=88"`` (value).
    Unknown faults are ignored on purpose: a scenario written for a newer build
    must not crash an older one.
    """

    def __init__(self, specs: list[str] | None = None) -> None:
        self._flags: dict[str, str] = {}
        for spec in specs or []:
            self.add(spec)

    def add(self, spec: str) -> None:
        if "=" not in spec:
            self._flags[spec.strip()] = "true"
            return
        name, _, value = spec.partition("=")
        self._flags[name.strip()] = value.strip()

    def present(self, name: str) -> bool:
        return name in self._flags

    def enabled(self, name: str, default: bool = False) -> bool:
        raw = self._flags.get(name)
        if raw is None:
            return default
        return raw.lower() in {"1", "true", "yes", "on"}

    def value(self, name: str, default: float = 0.0) -> float:
        raw = self._flags.get(name)
        if raw is None:
            return default
        try:
            return float(raw)
        except ValueError:
            return default

    def __contains__(self, name: str) -> bool:
        return name in self._flags

    def __repr__(self) -> str:  # pragma: no cover - debug helper
        return f"Faults({self._flags})"

    @classmethod
    def from_scenario(cls, scenario: Scenario) -> Faults:
        """Scenario faults support ``name=value@seconds`` (applies after that time)."""
        plain = [f.split("@", 1)[0] for f in scenario.faults]
        return cls(plain)


class MockPacketSource:
    """Replays a scenario timeline; supports ``capture.stall`` and ``nic.disappear``."""

    def __init__(
        self,
        traffic: SyntheticTraffic | None = None,
        faults: Faults | None = None,
    ) -> None:
        self.traffic = traffic
        self.faults = faults or Faults()
        self._running = False
        self._started_at: float = 0.0

    @property
    def running(self) -> bool:
        return self._running and not self.faults.enabled("nic.disappear")

    def start(self) -> None:
        if self.traffic is None:
            raise HalError("no scenario loaded into the packet source", operation="capture.start")
        self._running = True
        self._started_at = time.monotonic()

    def stop(self) -> None:
        self._running = False

    def frames(self) -> Iterator[PacketMeta]:
        if not self.running:
            return
        if self.faults.enabled("capture.stall"):
            # A stalled capture yields nothing at all — the watchdog must notice.
            return
        yield from (meta for _, meta in (self.traffic.timeline() if self.traffic else []))

    # -- scenario metadata exposed as "ambient" HAL state -------------------
    def announcements(self, now: float) -> list[ServiceAnnouncement]:
        if self.traffic is None or not self.running:
            return []
        return self.traffic.announcements(now)

    def declared_trust(self) -> dict[str, str]:
        return self.traffic.declared_trust() if self.traffic else {}

    def declared_vendors(self) -> dict[str, str]:
        return self.traffic.declared_vendors() if self.traffic else {}

    def declared_classes(self) -> dict[str, str]:
        return self.traffic.declared_classes() if self.traffic else {}


class MockBridge:
    """Records every bridge/firewall intent. Never touches the kernel."""

    def __init__(self, profile: dict[str, Any] | None = None, faults: Faults | None = None) -> None:
        profile = profile or {}
        bridge = profile.get("bridge", {})
        self.wan_if = bridge.get("wan_if", "mock-wan0")
        self.lan_if = bridge.get("lan_if", "mock-lan0")
        self.bridge_if = bridge.get("bridge_if", "br0")
        self.faults = faults or Faults()

        self.calls: list[dict[str, Any]] = []
        self.created = False
        self.removed = False
        self.ruleset_path: str | None = None
        self.blocked_macs: set[str] = set()
        self.blocked_ips: set[str] = set()
        self.rate_limits: dict[str, int] = {}
        self.dns_blocks: set[str] = set()

    # -- recording ---------------------------------------------------------
    def _record(self, op: str, **kwargs: Any) -> None:
        self.calls.append({"op": op, "ts": time.time(), **kwargs})

    def calls_of(self, op: str) -> list[dict[str, Any]]:
        return [c for c in self.calls if c["op"] == op]

    # -- BridgeController --------------------------------------------------
    def create(self, wan_if: str, lan_if: str) -> None:
        self._record("create", wan_if=wan_if, lan_if=lan_if)
        if self.faults.enabled("bridge.create_error"):
            raise HalError("injected bridge failure", operation="bridge.create")
        self.created = True
        self.removed = False

    def verify(self, timeout_s: int = 90) -> bool:
        self._record("verify", timeout_s=timeout_s)
        if self.faults.enabled("bridge.verify_fail"):
            return False
        return self.created

    def remove(self) -> None:
        self._record("remove")
        self.created = False
        self.removed = True

    def state(self) -> BridgeState:
        members = [self.wan_if, self.lan_if] if self.created else []
        return BridgeState(
            name=self.bridge_if,
            exists=self.created,
            member_interfaces=members,
            has_ip=False,
            detail="mock",
        )

    def load_ruleset(self, path: str) -> None:
        self._record("load_ruleset", path=path)
        self.ruleset_path = path

    def block_mac(self, mac: str) -> None:
        mac = normalise_mac(mac)
        self._record("block_mac", mac=mac)
        self.blocked_macs.add(mac)

    def unblock_mac(self, mac: str) -> None:
        mac = normalise_mac(mac)
        self._record("unblock_mac", mac=mac)
        self.blocked_macs.discard(mac)

    def block_ip(self, ip: str) -> None:
        ip = normalise_ip(ip)
        self._record("block_ip", ip=ip)
        self.blocked_ips.add(ip)

    def unblock_ip(self, ip: str) -> None:
        ip = normalise_ip(ip)
        self._record("unblock_ip", ip=ip)
        self.blocked_ips.discard(ip)

    def rate_limit(self, ip: str, kbps: int) -> None:
        ip = normalise_ip(ip)
        if kbps <= 0:
            raise ValueError("kbps must be positive")
        self._record("rate_limit", ip=ip, kbps=kbps)
        self.rate_limits[ip] = kbps

    def unrate_limit(self, ip: str) -> None:
        ip = normalise_ip(ip)
        self._record("unrate_limit", ip=ip)
        self.rate_limits.pop(ip, None)

    def dns_block(self, domain: str) -> None:
        self._record("dns_block", domain=domain)
        self.dns_blocks.add(domain)

    def unblock_dns(self, domain: str) -> None:
        self._record("unblock_dns", domain=domain)
        self.dns_blocks.discard(domain)

    def list_rules(self) -> list[dict[str, Any]]:
        return [
            {"kind": "mac", "value": m} for m in sorted(self.blocked_macs)
        ] + [
            {"kind": "ip", "value": i} for i in sorted(self.blocked_ips)
        ] + [
            {"kind": "rate_limit", "value": ip, "kbps": kbps}
            for ip, kbps in sorted(self.rate_limits.items())
        ] + [
            {"kind": "dns_block", "value": d} for d in sorted(self.dns_blocks)
        ]

    def active_blocks(self) -> set[tuple[str, str]]:
        return {
            *(("block_mac", m) for m in self.blocked_macs), *(("block_ip", i) for i in self.blocked_ips),
            *(("rate_limit", i) for i in self.rate_limits), *(("dns_block", d) for d in self.dns_blocks),
        }


class MockHealth:
    """Scriptable thermals/disk/self-protection status."""

    def __init__(self, faults: Faults | None = None, disk_pct: float = 22.0) -> None:
        self.faults = faults or Faults()
        self.disk_pct = disk_pct
        self.started = time.time()

    def read(self) -> HealthReading:
        temp = self.faults.value("thermal", 47.5)
        flags = int(self.faults.value("throttle_flags", 0))
        return HealthReading(
            cpu_temp_c=temp,
            throttled=flags != 0,
            throttled_flags=flags,
            disk_used_pct=self.disk_used_pct(),
            fan_rpm=int(self.faults.value("fan_rpm", 0)) or None,
            uptime_s=time.time() - self.started,
            load_avg=self.faults.value("load_avg", 0.35),
        )

    def disk_used_pct(self, path: str | None = None) -> float:
        return self.faults.value("disk", self.disk_pct)

    def boot_is_read_only(self) -> bool | None:
        return self.faults.enabled("boot_readonly", default=True)

    def luks_status(self) -> dict[str, Any] | None:
        if self.faults.enabled("luks_absent"):
            return {"encrypted": False, "device": None}
        return {"encrypted": True, "device": "/dev/mock/nvme0n1p3", "cipher": "aes-xts-plain64"}

    def process_running(self, name: str) -> bool | None:
        """Scripted with the ``process:<name>`` fault (on = running); unknown otherwise."""
        key = f"process:{name}"
        if not self.faults.present(key):
            return None
        return self.faults.enabled(key)

    def service_state(self, name: str) -> dict[str, str] | None:
        """There is no service manager to ask in a simulation."""
        return None

    def program_version(self, program: str, flag: str) -> dict[str, str | None] | None:
        return None


class MockWatchdog:
    """Real in-process timer standing in for systemd's ``WatchdogSec``."""

    def __init__(self) -> None:
        self._timer: threading.Timer | None = None
        self.expiries = 0

    @property
    def armed(self) -> bool:
        return self._timer is not None and self._timer.is_alive()

    def arm(self, timeout_s: int, on_expire: Callable[[], None]) -> None:
        self.disarm()

        def _fire() -> None:
            self.expiries += 1
            on_expire()

        self._timer = threading.Timer(timeout_s, _fire)
        self._timer.daemon = True
        self._timer.start()

    def disarm(self) -> None:
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None

    def notify_ready(self) -> None:
        return

    def notify_watchdog(self) -> None:
        return


class MockAccessPoint:
    def __init__(self) -> None:
        self.ssid: str | None = None
        self.state = "down"
        self.transitions: list[str] = []

    def start_ap(self, ssid: str, password: str | None = None) -> None:
        self.ssid = ssid
        self.state = "up"
        self.transitions.append(f"ap:{ssid}")

    def stop_ap(self) -> None:
        self.state = "down"
        self.transitions.append("ap:down")

    def status(self) -> str:
        return self.state


class MockScanner:
    """Canned scan results. Records targets so T-VS-01 can prove fragile devices are skipped."""

    def __init__(self, faults: Faults | None = None) -> None:
        self.calls: list[str] = []
        self.faults = faults or Faults()
        self.stop_when: Callable[[str], str | None] = lambda ip: None

    def syn_scan(self, ip: str, ports: list[int], timeout_s: float = 30) -> dict[str, Any]:
        why = self.stop_when(ip)
        if why:
            raise HalCancelled(why, operation="scanner.syn_scan")
        self.calls.append(ip)
        if self.faults.enabled("scan.timeout"):
            raise HalUnavailable("scan timed out (injected)", operation="scanner.syn_scan")
        return {
            "host": ip,
            "state": "up",
            "services": [
                {"port": 80, "proto": "tcp", "service": "http", "product": "lighttpd",
                 "version": "1.4.59"},
                {"port": 443, "proto": "tcp", "service": "https", "product": "lighttpd",
                 "version": "1.4.59"},
                {"port": 23, "proto": "tcp", "service": "telnet", "product": "BusyBox telnetd",
                 "version": "1.31"},
            ],
        }


class MockIdentity:
    def __init__(self, serial: str = "DEV000000000000") -> None:
        self._serial = serial

    def serial(self) -> str:
        return self._serial

    def hostname(self) -> str | None:
        return None

    def own_macs(self) -> set[str]:
        return set()

    def own_ips(self) -> set[str]:
        return set()

    def gateway_ips(self) -> set[str]:
        return set()
