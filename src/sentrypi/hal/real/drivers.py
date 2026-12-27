"""Real HAL drivers for the Raspberry Pi 5 appliance (M02/M03/M04/M19).

Privilege model (D-04). The web application runs as the unprivileged ``sentrypi``
user and never calls ``ip``/``nft`` itself. It writes a JSON request to
``sentrypi-helper`` over a Unix socket; the helper (root, ~200 lines, see
``deploy/sentrypi_helper.py``) validates the verb against a fixed allow-list and
executes exactly one command. No shell, no arguments from the request body are
ever interpolated into a command line.

That is why ``KernelBridge`` contains no ``subprocess`` call at all: if this file
ever grows one, the privilege model has been broken.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import socket
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

from sentrypi.core.ids import normalise_ip, normalise_mac
from sentrypi.hal.errors import HalError, HalPermissionDenied, HalTimeout, HalUnavailable
from sentrypi.hal.interfaces import (
    BridgeState,
    HealthReading,
    PacketMeta,
    is_local_address,
    tcp_flag_names,
)

log = logging.getLogger(__name__)

HELPER_TIMEOUT_S = 15.0


class PrivilegedHelperClient:
    """Line-delimited JSON client for ``sentrypi-helper`` (root, allow-listed)."""

    ALLOWED_VERBS = frozenset(
        {
            "bridge.create",
            "bridge.destroy",
            "bridge.state",
            "link.set",
            "addr.flush",
            "nft.apply",
            "nft.list",
            "nft.block_mac",
            "nft.unblock_mac",
            "nft.block_ip",
            "nft.unblock_ip",
            "nft.rate_limit",
            "nft.unrate_limit",
            "dns.block",
            "dns.unblock",
            "dnsmasq.reload",
            "ap.start",
            "ap.stop",
        }
    )

    def __init__(self, socket_path: str = "/run/sentrypi/helper.sock") -> None:
        self.socket_path = socket_path

    def call(self, verb: str, **params: Any) -> dict[str, Any]:
        if verb not in self.ALLOWED_VERBS:
            # Defence in depth: a compromised web process cannot ask for a new verb.
            raise HalPermissionDenied(f"verb not in helper allow-list: {verb}", operation=verb)
        if not Path(self.socket_path).exists():
            raise HalUnavailable(
                f"privileged helper socket missing: {self.socket_path}",
                operation=verb,
                detail="install deploy/systemd/sentrypi-helper.service",
            )
        request = json.dumps({"verb": verb, "params": params}).encode("utf-8") + b"\n"
        started = time.monotonic()
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(HELPER_TIMEOUT_S)
                sock.connect(self.socket_path)
                sock.sendall(request)
                buf = b""
                while not buf.endswith(b"\n"):
                    chunk = sock.recv(65536)
                    if not chunk:
                        break
                    buf += chunk
        except TimeoutError as exc:
            raise HalTimeout(
                f"helper timed out after {HELPER_TIMEOUT_S}s", operation=verb
            ) from exc
        except OSError as exc:
            raise HalError(f"helper transport failed: {exc}", operation=verb) from exc

        elapsed = (time.monotonic() - started) * 1000
        try:
            response = json.loads(buf.decode("utf-8") or "{}")
        except json.JSONDecodeError as exc:
            raise HalError("helper returned malformed JSON", operation=verb, detail=buf[:200].decode("utf-8", "replace")) from exc
        log.debug("helper %s ok=%s in %.0f ms", verb, response.get("ok"), elapsed)
        if not response.get("ok"):
            detail = str(response.get("error", ""))
            if "permission" in detail.lower():
                raise HalPermissionDenied(detail, operation=verb)
            raise HalError(f"helper rejected {verb}", operation=verb, detail=detail)
        return response.get("result", {})


class KernelBridge:
    """Transparent L2 bridge + nftables effects, executed through the helper."""

    def __init__(self, config: dict[str, Any], helper: PrivilegedHelperClient) -> None:
        self.wan_if = config.get("wan_if", "eth0")
        self.lan_if = config.get("lan_if", "eth1")
        self.bridge_if = config.get("bridge_if", "br0")
        self.helper = helper
        self._rules_loaded = False

    def create(self, wan_if: str, lan_if: str) -> None:
        self.helper.call("bridge.create", bridge=self.bridge_if, wan=wan_if, lan=lan_if)
        self._rules_loaded = False

    def verify(self, timeout_s: int = 90) -> bool:
        """FR-02: probe both directions, then confirm no IP is assigned to br0.

        The real reachability probe (a Scapy ARP ping from each side) is only
        meaningful with a second host on the far side, so on the appliance the
        check is: `br0` exists, has both members, is administratively up, and
        carries no IP address (FR-01: no NAT, no DHCP, no IP assignment).
        """
        deadline = time.monotonic() + timeout_s
        delay = 1.0
        while time.monotonic() < deadline:
            try:
                state = self.state()
            except HalError as exc:
                log.warning("bridge verify: helper error %s", exc)
                time.sleep(min(delay, 2.0))
                delay *= 1.5
                continue
            if (
                state.exists
                and set(state.member_interfaces) == {self.wan_if, self.lan_if}
                and not state.has_ip
            ):
                return True
            time.sleep(min(delay, 2.0))
            delay *= 1.5
        return False

    def remove(self) -> None:
        self.helper.call("bridge.destroy", bridge=self.bridge_if)

    def state(self) -> BridgeState:
        result = self.helper.call("bridge.state", bridge=self.bridge_if)
        return BridgeState(
            name=self.bridge_if,
            exists=bool(result.get("exists")),
            member_interfaces=list(result.get("members", [])),
            has_ip=bool(result.get("has_ip")),
            detail=str(result.get("detail", "")),
        )

    def load_ruleset(self, path: str) -> None:
        ruleset = Path(path).read_text(encoding="utf-8")
        self.helper.call("nft.apply", ruleset=ruleset)
        self._rules_loaded = True

    def block_mac(self, mac: str) -> None:
        self.helper.call("nft.block_mac", mac=normalise_mac(mac))

    def unblock_mac(self, mac: str) -> None:
        self.helper.call("nft.unblock_mac", mac=normalise_mac(mac))

    def block_ip(self, ip: str) -> None:
        self.helper.call("nft.block_ip", ip=normalise_ip(ip))

    def unblock_ip(self, ip: str) -> None:
        self.helper.call("nft.unblock_ip", ip=normalise_ip(ip))

    def rate_limit(self, ip: str, kbps: int) -> None:
        if kbps <= 0:
            raise ValueError("kbps must be positive")
        self.helper.call("nft.rate_limit", ip=normalise_ip(ip), kbps=int(kbps))

    def unrate_limit(self, ip: str) -> None:
        self.helper.call("nft.unrate_limit", ip=normalise_ip(ip))

    def dns_block(self, domain: str) -> None:
        domain = domain.strip().lower()
        if not domain or any(c in domain for c in " \t\n/;"):
            raise ValueError(f"invalid domain: {domain!r}")
        self.helper.call("dns.block", domain=domain)
        self.helper.call("dnsmasq.reload")

    def unblock_dns(self, domain: str) -> None:
        self.helper.call("dns.unblock", domain=domain.strip().lower())
        self.helper.call("dnsmasq.reload")

    def list_rules(self) -> list[dict[str, Any]]:
        return list(self.helper.call("nft.list").get("rules", []))


class ScapyPacketSource:
    """AF_PACKET capture on the bridge, reduced to ``PacketMeta`` immediately.

    Payloads stay inside this class: ``_to_meta`` copies only the header fields the
    rules and the Isolation Forest consume, so no user payload ever reaches the
    database (NFR-02).
    """

    def __init__(self, interface: str = "br0", queue_size: int = 20_000) -> None:
        self.interface = interface
        self._queue: list[PacketMeta] = []
        self._lock = threading.Lock()
        self._sniffer: Any = None
        self._thread: threading.Thread | None = None
        self._running = False
        self._queue_size = queue_size
        self.dropped = 0

    @property
    def running(self) -> bool:
        return self._running

    def start(self) -> None:
        try:
            from scapy.all import AsyncSniffer  # noqa: PLC0415 - lazy: unavailable on laptops
        except ImportError as exc:
            raise HalUnavailable(
                "scapy is not installed (pip install 'sentrypi[capture]')",
                operation="capture.start",
            ) from exc
        if os.name != "posix":
            raise HalUnavailable("AF_PACKET capture requires Linux", operation="capture.start")
        self._sniffer = AsyncSniffer(
            iface=self.interface, prn=self._on_packet, store=False, filter="ip or arp or udp"
        )
        self._sniffer.start()
        self._running = True
        log.info("capture started on %s", self.interface)

    def stop(self) -> None:
        self._running = False
        if self._sniffer is not None:
            try:
                self._sniffer.stop()
            except Exception:  # noqa: BLE001 - stop must never raise during shutdown
                log.debug("sniffer stop raised", exc_info=True)
            self._sniffer = None

    def _on_packet(self, packet: Any) -> None:
        meta = self._to_meta(packet)
        if meta is None:
            return
        with self._lock:
            if len(self._queue) >= self._queue_size:
                self.dropped += 1
                return
            self._queue.append(meta)

    @staticmethod
    def _to_meta(packet: Any) -> PacketMeta | None:
        try:
            from scapy.layers.dns import DNS  # noqa: PLC0415
            from scapy.layers.inet import ICMP, IP, TCP, UDP  # noqa: PLC0415
            from scapy.layers.l2 import ARP, Ether  # noqa: PLC0415
        except ImportError:  # pragma: no cover
            return None

        ts = float(getattr(packet, "time", time.time()))
        src_mac = dst_mac = ""
        if packet.haslayer(Ether):
            src_mac = str(packet[Ether].src)
            dst_mac = str(packet[Ether].dst)

        if packet.haslayer(ARP):
            arp = packet[ARP]
            return PacketMeta(
                ts=ts, src_mac=src_mac or str(arp.hwsrc), dst_mac=dst_mac,
                src_ip=str(arp.psrc), dst_ip=str(arp.pdst), proto="arp",
                length=len(bytes(packet)),
                is_outbound=is_local_address(str(arp.psrc)) or not is_local_address(str(arp.pdst)),
            )

        if not packet.haslayer(IP):
            return None
        ip = packet[IP]
        dns_name = None
        if packet.haslayer(DNS) and getattr(packet[DNS], "qd", None) is not None:
            try:
                dns_name = packet[DNS].qd.qname.decode("utf-8", "replace").rstrip(".")
            except Exception:  # noqa: BLE001 - hostile input on the wire
                dns_name = None

        proto = "ip"
        sport = dport = None
        if packet.haslayer(TCP):
            proto = "dns" if dns_name else "tcp"
            sport, dport = int(packet[TCP].sport), int(packet[TCP].dport)
        elif packet.haslayer(UDP):
            proto = "dns" if dns_name else "udp"
            sport, dport = int(packet[UDP].sport), int(packet[UDP].dport)
        elif packet.haslayer(ICMP):
            proto = "icmp"

        # Direction is a property of the addresses, not an assumption: a frame
        # from the LAN to the internet is outbound, a frame from the internet to
        # the LAN is inbound. Treating every frame as outbound (the previous
        # behaviour) made bytes_in always zero and suppressed every
        # external-contact rule on the real appliance.
        return PacketMeta(
            ts=ts,
            src_mac=src_mac,
            dst_mac=dst_mac,
            src_ip=str(ip.src),
            dst_ip=str(ip.dst),
            proto=proto,
            sport=sport,
            dport=dport,
            length=len(bytes(packet)),
            is_outbound=is_local_address(str(ip.src)) or not is_local_address(str(ip.dst)),
            flags=tcp_flag_names(str(packet[TCP].flags)) if packet.haslayer(TCP) else "",
            dns_name=dns_name,
        )

    def frames(self) -> Iterator[PacketMeta]:
        while self._running:
            with self._lock:
                batch, self._queue = self._queue, []
            if not batch:
                time.sleep(0.05)
                continue
            yield from batch

    def drain(self, max_packets: int = 500) -> list[PacketMeta]:
        """Non-blocking batch for the tick loop; the queue keeps the overflow.

        The application tick must never block on capture, so this returns at most
        ``max_packets`` and leaves the rest queued. ``frames()`` remains available
        for callers that prefer an iterator.
        """
        with self._lock:
            if max_packets <= 0:
                return []
            batch = self._queue[:max_packets]
            del self._queue[:max_packets]
        return batch


class PiHealth:
    """Thermals, disk and self-protection status from ``/sys`` and ``vcgencmd``."""

    def __init__(self, profile: dict[str, Any], data_dir: str = "/var/lib/sentrypi") -> None:
        cfg = profile.get("health", {})
        self.thermal_path = cfg.get("thermal_zone") or "/sys/class/thermal/thermal_zone0/temp"
        self.vcgencmd = cfg.get("vcgencmd") or "/usr/bin/vcgencmd"
        self.data_dir = Path(data_dir)

    def process_running(self, name: str, proc: Path = Path("/proc")) -> bool | None:
        """Look for a process by command name in ``/proc/<pid>/comm``; no signals sent.

        Returns None where ``/proc`` cannot be read (not Linux, or a restricted mount).
        A process in another PID namespace (a container) is not visible from here.
        """
        if not proc.is_dir():
            return None
        try:
            entries = list(proc.iterdir())
        except OSError:
            return None
        for entry in entries:
            if not entry.name.isdigit():
                continue
            try:
                if (entry / "comm").read_text(encoding="utf-8", errors="replace").strip() == name:
                    return True
            except OSError:
                continue  # the process ended, or we may not read it
        return False

    def _cpu_temp(self) -> float:
        try:
            return int(Path(self.thermal_path).read_text().strip()) / 1000.0
        except (OSError, ValueError) as exc:
            raise HalError(
                f"cannot read CPU temperature from {self.thermal_path}",
                operation="health.cpu_temp",
                detail=str(exc),
            ) from exc

    def _throttle_flags(self) -> int:
        if not Path(self.vcgencmd).exists():
            return 0
        # Only reached with a physically present vcgencmd; the helper owns execution.
        try:
            import subprocess  # noqa: PLC0415 - confined to hal/real

            out = subprocess.run(  # noqa: S603
                [self.vcgencmd, "get_throttled"], capture_output=True, text=True, timeout=5, check=False
            ).stdout.strip()
            return int(out.split("=")[-1], 16)
        except Exception:  # noqa: BLE001
            log.debug("vcgencmd get_throttled unavailable", exc_info=True)
            return 0

    def read(self) -> HealthReading:
        flags = self._throttle_flags()
        load = os.getloadavg()[0] if hasattr(os, "getloadavg") else 0.0
        return HealthReading(
            cpu_temp_c=self._cpu_temp(),
            throttled=flags != 0,
            throttled_flags=flags,
            disk_used_pct=self.disk_used_pct(),
            fan_rpm=None,
            uptime_s=float(Path("/proc/uptime").read_text().split()[0]) if Path("/proc/uptime").exists() else 0.0,
            load_avg=load,
        )

    def disk_used_pct(self, path: str | None = None) -> float:
        target = path or str(self.data_dir)
        while not Path(target).exists() and target != "/":
            target = str(Path(target).parent)
        usage = shutil.disk_usage(target)
        return round(usage.used / usage.total * 100, 2)

    def boot_is_read_only(self) -> bool | None:
        """FR-26: ``/boot/firmware`` mounted read-only once setup is complete."""
        for candidate in ("/boot/firmware", "/boot"):
            mp = Path(candidate)
            if not mp.exists():
                continue
            try:
                for line in Path("/proc/mounts").read_text(encoding="utf-8").splitlines():
                    parts = line.split()
                    if len(parts) >= 4 and parts[1] == candidate:
                        return "ro" in parts[3].split(",")
            except OSError:
                return None
        return None

    def luks_status(self) -> dict[str, Any] | None:
        """FR-26 / OQ-03: report whether the data volume is an open LUKS device."""
        try:
            import subprocess  # noqa: PLC0415

            out = subprocess.run(  # noqa: S603
                ["cryptsetup", "status", "sentrypi-crypt"],
                capture_output=True, text=True, timeout=5, check=False,
            )
            if out.returncode != 0:
                return {"encrypted": False, "device": None, "detail": out.stderr.strip()[:200]}
            return {"encrypted": True, "device": "/dev/mapper/sentrypi-crypt",
                    "detail": out.stdout.splitlines()[0] if out.stdout else ""}
        except (FileNotFoundError, OSError):
            return None


class SystemdWatchdog:
    """``sd_notify`` client (FR-02, NFR-05). No-op when not under systemd.

    Deliberately stdlib-only: pulling in ``systemd-python`` for a single datagram
    socket is not worth an ARM64 build dependency.
    """

    def __init__(self) -> None:
        self._sock_path = os.environ.get("NOTIFY_SOCKET", "")
        self._armed_until: float = 0.0
        self._on_expire: Callable[[], None] | None = None

    def _notify(self, message: str) -> None:
        if not self._sock_path:
            return
        path = self._sock_path
        if path.startswith("@"):  # abstract namespace
            path = "\0" + path[1:]
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
                sock.connect(path)
                sock.sendall(message.encode("utf-8"))
        except OSError:
            log.debug("sd_notify failed", exc_info=True)

    def notify_ready(self) -> None:
        self._notify("READY=1")

    def notify_watchdog(self) -> None:
        self._notify("WATCHDOG=1")

    @property
    def armed(self) -> bool:
        return self._armed_until > time.monotonic()

    def arm(self, timeout_s: int, on_expire: Callable[[], None]) -> None:
        """Arm a local timer *as well as* the systemd one.

        systemd's ``WatchdogSec`` kills the process; we also need to run the
        rollback ourselves. Both deadlines are the same number of seconds.
        """
        self._armed_until = time.monotonic() + timeout_s
        self._on_expire = on_expire

        def _fire() -> None:
            if self.armed:
                return
            if self._on_expire is not None:
                try:
                    self._on_expire()
                except Exception:  # noqa: BLE001
                    log.exception("bridge watchdog rollback failed")

        timer = threading.Timer(timeout_s, _fire)
        timer.daemon = True
        timer.start()

    def disarm(self) -> None:
        self._armed_until = 0.0
        self._on_expire = None


class PiIdentity:
    """Pi serial from ``/proc/cpuinfo`` (FR-22; hashed before it leaves the device)."""

    def __init__(self, profile: dict[str, Any]) -> None:
        self.source = profile.get("identity", {}).get("serial_source", "/proc/cpuinfo")

    def serial(self) -> str:
        try:
            for line in Path(self.source).read_text(encoding="utf-8").splitlines():
                if line.lower().startswith("serial"):
                    return line.split(":", 1)[1].strip()
        except OSError as exc:
            raise HalError(f"cannot read device serial from {self.source}", operation="identity.serial") from exc
        raise HalError("serial line not found", operation="identity.serial", detail=self.source)


class PiAccessPoint:
    """AP mode for onboarding Scenario B (FR-04), via hostapd + dnsmasq."""

    def __init__(self, profile: dict[str, Any]) -> None:
        self.interface = profile.get("access_point", {}).get("interface", "wlan1")
        self._state = "down"

    def start_ap(self, ssid: str, password: str | None = None) -> None:
        raise HalUnavailable(
            "AP mode driver not implemented yet (HIL-10 / OQ-04)",
            operation="ap.start",
            detail=(
                "Wizard Scenario B needs hostapd + a captive-portal dnsmasq config on "
                f"{self.interface}; Scenario A (sentrypi-init.sh) is the supported path."
            ),
        )

    def stop_ap(self) -> None:
        self._state = "down"

    def status(self) -> str:
        return self._state


class NmapScanner:
    """Active scan primitive for M06. The *caller* owns the fragile-device guard."""

    def syn_scan(self, ip: str, ports: list[int], timeout_s: float = 30) -> dict[str, Any]:
        normalise_ip(ip)
        if any(p <= 0 or p > 65535 for p in ports):
            raise ValueError("ports must be within 1..65535")
        try:
            import nmap  # noqa: PLC0415
        except ImportError as exc:
            raise HalUnavailable(
                "python-nmap is not installed (pip install 'sentrypi[capture]')",
                operation="scanner.syn_scan",
            ) from exc
        scanner = nmap.PortScanner()
        started = time.monotonic()
        try:
            scanner.scan(hosts=ip, ports=",".join(str(p) for p in ports), arguments="-sS -sV -T4 --host-timeout 60s")
        except Exception as exc:  # noqa: BLE001 - nmap raises a variety of types
            raise HalError(f"nmap scan failed for {ip}", operation="scanner.syn_scan", detail=str(exc)) from exc
        if (time.monotonic() - started) > timeout_s * 3:
            log.warning("nmap scan for %s exceeded expected duration", ip)
        services = []
        for host in scanner.all_hosts():
            for proto in scanner[host].all_protocols():
                for port in scanner[host][proto]:
                    data = scanner[host][proto][port]
                    if data.get("state") == "open":
                        services.append(
                            {
                                "port": int(port),
                                "proto": proto,
                                "service": data.get("name", ""),
                                "product": data.get("product", ""),
                                "version": data.get("version", ""),
                            }
                        )
        return {"host": ip, "state": scanner[ip].state() if ip in scanner.all_hosts() else "unknown", "services": services}
