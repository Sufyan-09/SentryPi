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
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from sentrypi.core.ids import normalise_ip, normalise_mac
from sentrypi.hal.errors import (
    HalCancelled,
    HalError,
    HalPermissionDenied,
    HalTimeout,
    HalUnavailable,
)
from sentrypi.hal.interfaces import (
    BridgeState,
    HealthReading,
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
        sent = False
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(HELPER_TIMEOUT_S)
                sock.connect(self.socket_path)
                sock.sendall(request)
                sent = True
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
            if sent:  # asked, but not told: the helper may have done it
                raise HalTimeout(f"lost the helper before it answered: {exc}", operation=verb) from exc
            raise HalError(f"helper transport failed: {exc}", operation=verb) from exc
        if not buf:
            raise HalTimeout("the helper closed the connection without an answer", operation=verb)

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

    #: What deploy/nftables/sentrypi.nft lets a slowed-down address use, in kbytes/second.
    RATE = 512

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
        if kbps != self.RATE:
            # One fixed rate in the ruleset: never report a limit that is not applied.
            raise HalError(f"only {self.RATE} kbytes/second can be applied, not {kbps}", operation="nft.rate_limit")
        self.helper.call("nft.rate_limit", ip=normalise_ip(ip), kbps=int(kbps))

    def unrate_limit(self, ip: str) -> None:
        self.helper.call("nft.unrate_limit", ip=normalise_ip(ip))

    def dns_block(self, domain: str) -> None:
        domain = domain.strip().lower()
        if not domain or any(c in domain for c in " \t\n/;"):
            raise ValueError(f"invalid domain: {domain!r}")
        self.helper.call("dns.block", domain=domain)
        if not self.helper.call("dnsmasq.reload").get("reloaded"):
            # Saved for a resolver that is not running: nothing is blocked. Take it back.
            self.helper.call("dns.unblock", domain=domain)
            raise HalUnavailable(
                "dnsmasq is not running on this SentryPi, so no website can be blocked", operation="dns.block"
            )

    def unblock_dns(self, domain: str) -> None:
        self.helper.call("dns.unblock", domain=domain.strip().lower())
        self.helper.call("dnsmasq.reload")

    def list_rules(self) -> list[dict[str, Any]]:
        return list(self.helper.call("nft.list").get("rules", []))

    def active_blocks(self) -> set[tuple[str, str]]:
        """What the kernel and the resolver have now, not what was asked for."""
        listed = self.helper.call("nft.list")
        sets = listed.get("sets", {})
        return {
            *(("block_mac", normalise_mac(e)) for e in sets.get("blocked_macs", [])),
            *(("block_ip", e) for e in sets.get("blocked_ips", [])),
            *(("rate_limit", e) for e in sets.get("rate_limited_ips", [])),
            *(("dns_block", e) for e in listed.get("domains", [])),
        }


_SERVICE = re.compile(r"[A-Za-z0-9][A-Za-z0-9:_.@-]{0,200}")


def _ask_program(words: list[str]) -> str | None:
    """What a program prints, or None. For questions only: fixed words, no shell, no privileges."""
    import subprocess  # noqa: PLC0415 - confined to hal/real

    try:
        done = subprocess.run(  # noqa: S603
            words, capture_output=True, text=True, timeout=5, check=False, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return None
    return done.stdout + done.stderr if done.returncode == 0 else None


class PiHealth:
    """Thermals, disk and self-protection status from ``/sys`` and ``vcgencmd``."""

    def __init__(self, profile: dict[str, Any], data_dir: str = "/var/lib/sentrypi") -> None:
        cfg = profile.get("health", {})
        self.thermal_path = cfg.get("thermal_zone") or "/sys/class/thermal/thermal_zone0/temp"
        self.vcgencmd = cfg.get("vcgencmd") or "/usr/bin/vcgencmd"
        self.data_dir = Path(data_dir)
        self._versions: dict[str, tuple[float, str]] = {}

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

    def service_state(self, name: str) -> dict[str, str] | None:
        """Ask systemd, which answers everybody. Nothing is started, stopped or changed."""
        if not _SERVICE.fullmatch(name):
            return None
        wanted = "LoadState,ActiveState,SubState,Result,ExecMainStatus,NRestarts,ExecStartPre"
        text = _ask_program(["systemctl", "show", "--no-pager", f"--property={wanted}", name])
        found = dict(line.split("=", 1) for line in (text or "").splitlines() if "=" in line)
        if found.get("LoadState") in (None, "not-found"):
            return None
        checks = found.pop("ExecStartPre", "")
        found["PreStartFailed"] = "yes" if re.search(r"status=[1-9]", checks) else "no"
        return found

    def program_version(self, program: str, flag: str) -> dict[str, str | None] | None:
        """The version that a program says it has. It is run without privileges, once per installed file."""
        import shutil  # noqa: PLC0415 - confined to hal/real

        path = shutil.which(program)
        if path is None:
            return {"version": None}
        try:
            changed = os.stat(path).st_mtime
        except OSError:
            return {"version": ""}
        if self._versions.get(path, (0.0, ""))[0] != changed:
            found = re.search(r"[Vv]ersion\s+(\d+(?:\.\d+)+)", _ask_program([path, flag]) or "")
            self._versions[path] = (changed, found.group(1) if found else "")
        return {"version": self._versions[path][1]}

    def _cpu_temp(self) -> float | None:
        """Degrees, or None without a sensor: the disk must still be watched on a virtual machine."""
        if not Path(self.thermal_path).exists():
            return None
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

    def hostname(self) -> str | None:
        return socket.gethostname() or None

    def own_macs(self, net: Path = Path("/sys/class/net")) -> set[str]:
        """Read every time: an interface can be added, or change its address, while running."""
        macs: set[str] = set()
        try:
            interfaces = list(net.iterdir())
        except OSError:
            return macs
        for interface in interfaces:
            try:
                mac = normalise_mac((interface / "address").read_text(encoding="ascii").strip())
            except (OSError, ValueError):
                continue  # no address (a tunnel), or the interface just went away
            if mac != "00:00:00:00:00:00":  # loopback
                macs.add(mac)
        return macs

    def own_ips(self, trie: Path = Path("/proc/net/fib_trie")) -> set[str]:
        """This machine's IPv4 addresses, read from the kernel's routing table."""
        ips: set[str] = set()
        address = ""
        try:
            lines = trie.read_text(encoding="ascii").splitlines()
        except OSError:
            return ips
        for line in lines:
            words = line.split()
            if words[:1] == ["|--"]:
                address = words[1]
            elif words == ["/32", "host", "LOCAL"]:
                ips.add(address)
        return ips

    def gateway_ips(self, routes: Path = Path("/proc/net/route")) -> set[str]:
        """The IPv4 default gateways this machine uses."""
        gateways: set[str] = set()
        try:
            rows = [line.split() for line in routes.read_text(encoding="ascii").splitlines()[1:]]
        except OSError:
            return gateways
        for row in rows:
            # Interface, destination, gateway, flags: hexadecimal in host byte order.
            if len(row) > 3 and row[1] == "00000000" and int(row[3], 16) & 0x2:  # RTF_GATEWAY
                gateways.add(socket.inet_ntoa(int(row[2], 16).to_bytes(4, sys.byteorder)))
        return gateways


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

    #: Nmap gives up on the host after this, and then reports it without any port.
    HOST_TIMEOUT_S = 60
    ASK_EVERY_S = 0.5  # how often a running scan asks whether it may go on
    END_S = 3.0  # how long Nmap has to end by itself

    def __init__(self) -> None:
        self.stop_when: Callable[[str], str | None] = lambda ip: None

    @staticmethod
    def method(ports: str) -> tuple[str, str]:
        """How to scan with the rights this process has: (name, Nmap arguments).

        The service runs without root, where Nmap refuses a SYN scan and exits. A connect scan
        finds the same open TCP ports with ordinary connections; the device can log them.
        ``-PS`` asks the scanned ports themselves whether the device is there.
        """
        if getattr(os, "geteuid", lambda: 0)() == 0:
            return "syn", "-sS"
        return "connect", f"-sT -PS{ports}"

    def _run(self, command: list[str], ip: str, deadline: float) -> tuple[str, str]:
        """Run Nmap to its end, and end it early when the scan is no longer allowed.

        python-nmap offers no way to stop a scan. Only the process that was started here gets a
        signal, through its own handle, so no other Nmap on the machine is touched.
        """
        def may_go_on() -> None:
            why = self.stop_when(ip)
            if why:
                raise HalCancelled(why, operation="scanner.syn_scan")

        may_go_on()
        until = time.monotonic() + deadline
        process = subprocess.Popen(  # noqa: S603 - fixed program, checked address and port numbers
            command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            while True:
                try:
                    output, said = process.communicate(timeout=self.ASK_EVERY_S)
                    return output.decode("utf-8", "replace"), said.decode("utf-8", "replace")
                except subprocess.TimeoutExpired:
                    may_go_on()
                    if time.monotonic() >= until:
                        raise HalTimeout(f"nmap did not finish within {deadline:g}s",
                                         operation="scanner.syn_scan") from None
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.communicate(timeout=self.END_S)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.communicate()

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
        deadline = max(timeout_s, self.HOST_TIMEOUT_S) + 30
        started = time.monotonic()
        port_list = ",".join(str(p) for p in ports)
        method, how = self.method(port_list)
        try:
            scanner = nmap.PortScanner()  # raises when the nmap program is missing
            output, said = self._run(
                [scanner._nmap_path, "-oX", "-", ip, "-p", port_list,  # noqa: SLF001 - no other way to ask
                 *how.split(), "-sV", "-T4", "--host-timeout", f"{self.HOST_TIMEOUT_S}s"], ip, deadline)
            warnings = [line for line in said.splitlines() if line.lower().startswith("warning: ")]
            errors = [line for line in said.splitlines() if line.strip() and line not in warnings]
            scanner.analyse_nmap_xml_scan(output, said, errors, warnings)
        except HalError:
            raise
        except Exception as exc:  # noqa: BLE001 - nmap raises a variety of types
            raise HalError(f"nmap scan failed for {ip}", operation="scanner.syn_scan", detail=str(exc)) from exc
        hosts = scanner.all_hosts()
        answered = ip in hosts and any(scanner[ip][p] for p in scanner[ip].all_protocols())
        if not answered and time.monotonic() - started >= self.HOST_TIMEOUT_S:
            # Otherwise an abandoned scan would look like a device without open ports.
            raise HalTimeout(f"nmap gave up on {ip} after {self.HOST_TIMEOUT_S}s", operation="scanner.syn_scan")
        services = []
        for host in hosts:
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
        return {
            "host": ip, "state": scanner[ip].state() if ip in hosts else "unknown",
            "services": services, "method": method,
        }
