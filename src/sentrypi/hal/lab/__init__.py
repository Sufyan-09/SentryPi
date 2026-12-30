"""Lab HAL bundle — real kernel behaviour inside network namespaces (file 02, Option C).

This is the *same* driver code as ``hal.real``: the only difference is the privilege
plumbing. Inside a Debian VM that you own there is no need for a root helper socket,
so LocalNetnsRunner executes ip with -n <ns> and runs nftables via
ip netns exec <ns> nft ... (nft itself has no -n <ns> namespace option).

Because both paths implement the identical ``call(verb, **params)`` contract, the
HAL contract test (T-HAL-01) runs the same assertions against mock and lab and
catches drift between the two real code paths.
"""

from __future__ import annotations

import json
import logging
import shlex
import shutil
import subprocess  # noqa: S404 - confined to hal/
from typing import Any

from sentrypi.hal.errors import HalError, HalPermissionDenied, HalUnavailable
from sentrypi.hal.interfaces import HalBundle

log = logging.getLogger(__name__)

# Same allow-list as the privileged helper — kept in sync deliberately.
VERBS = frozenset(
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


class LocalNetnsRunner:
    """Executes allow-listed verbs inside a network namespace, argument-vector only."""

    def __init__(self, namespace: str = "sentry", ip_bin: str = "ip", nft_bin: str = "nft") -> None:
        self.namespace = namespace
        self.ip_bin = ip_bin
        self.nft_bin = nft_bin
        self.calls: list[list[str]] = []

    def _run(self, argv: list[str]) -> str:
        if not shutil.which(argv[0]):
            raise HalUnavailable(f"missing binary: {argv[0]}", operation=argv[0])
        self.calls.append(argv)
        log.debug("lab exec: %s", " ".join(shlex.quote(a) for a in argv))
        proc = subprocess.run(argv, capture_output=True, text=True, check=False)  # noqa: S603
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).strip()[:400]
            if "Operation not permitted" in detail or "permission" in detail.lower():
                raise HalPermissionDenied(
                    f"lab command needs CAP_NET_ADMIN: {argv[1:3]}", operation=argv[0], detail=detail
                )
            raise HalError(f"lab command failed: {argv[1:3]}", operation=argv[0], detail=detail)
        return proc.stdout

    def _run_nft(self, args: list[str], *, input_text: str | None = None) -> str:
        """Run nft inside the configured namespace; nft has no namespace flag."""
        if not shutil.which(self.ip_bin):
            raise HalUnavailable(f"missing binary: {self.ip_bin}", operation=self.ip_bin)
        if not shutil.which(self.nft_bin):
            raise HalUnavailable(f"missing binary: {self.nft_bin}", operation=self.nft_bin)
        argv = [self.ip_bin, "netns", "exec", self.namespace, self.nft_bin, *args]
        self.calls.append(argv)
        log.debug("lab exec: %s", " ".join(shlex.quote(a) for a in argv))
        proc = subprocess.run(
            argv, input=input_text, capture_output=True, text=True, check=False
        )  # noqa: S603
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).strip()[:400]
            if "Operation not permitted" in detail or "permission" in detail.lower():
                raise HalPermissionDenied(
                    "lab nft command needs CAP_NET_ADMIN", operation="nft", detail=detail
                )
            raise HalError("lab nft command failed", operation="nft", detail=detail)
        return proc.stdout

    def _element(self, family: str, table: str, set_name: str, element: str, *, add: bool) -> None:
        operation = "add" if add else "delete"
        self._run_nft([operation, "element", family, table, set_name, "{", element, "}"])

    def call(self, verb: str, **params: Any) -> dict[str, Any]:
        if verb not in VERBS:
            raise HalPermissionDenied(f"verb not in allow-list: {verb}", operation=verb)
        handler = getattr(self, f"_v_{verb.replace('.', '_')}")
        return handler(**params)

    # -- verb implementations ------------------------------------------------
    def _v_bridge_create(self, bridge: str, wan: str, lan: str) -> dict[str, Any]:
        self._run([self.ip_bin, "-n", self.namespace, "link", "add", bridge, "type", "bridge"])
        for member in (wan, lan):
            self._run([self.ip_bin, "-n", self.namespace, "link", "set", member, "master", bridge])
            self._run([self.ip_bin, "-n", self.namespace, "link", "set", member, "up"])
        self._run([self.ip_bin, "-n", self.namespace, "link", "set", bridge, "up"])
        # FR-01: a transparent bridge must not hold an address.
        self._run([self.ip_bin, "-n", self.namespace, "addr", "flush", "dev", bridge])
        return {"bridge": bridge}

    def _v_bridge_destroy(self, bridge: str) -> dict[str, Any]:
        self._run([self.ip_bin, "-n", self.namespace, "link", "del", bridge])
        return {"bridge": bridge}

    def _v_bridge_state(self, bridge: str) -> dict[str, Any]:
        # Listing all links succeeds even when the requested bridge is absent.
        # Asking ip link show for a missing device exits non-zero and used to
        # turn a normal "not created yet" state into a HAL exception.
        out = self._run([self.ip_bin, "-n", self.namespace, "-o", "link", "show"])
        names = {
            line.split(":")[1].strip().split("@", 1)[0]
            for line in out.splitlines()
            if len(line.split(":")) >= 3
        }
        if bridge not in names:
            return {"exists": False, "members": [], "has_ip": False, "detail": "no such link"}

        member_output = self._run([
            self.ip_bin, "-n", self.namespace, "-o", "link", "show", "master", bridge
        ])
        members = [
            line.split(":")[1].strip().split("@", 1)[0]
            for line in member_output.splitlines()
            if len(line.split(":")) >= 3
        ]
        addr = self._run([
            self.ip_bin, "-n", self.namespace, "-o", "addr", "show", "dev", bridge
        ])
        has_ip = any(
            " inet " in f" {line} " or " inet6 " in f" {line} "
            for line in addr.splitlines()
        )
        detail = next(
            (
                line.strip()
                for line in out.splitlines()
                if len(line.split(":")) >= 3
                and line.split(":")[1].strip().split("@", 1)[0] == bridge
            ),
            "",
        )
        return {
            "exists": True,
            "members": members,
            "has_ip": has_ip,
            "detail": detail[:200],
        }

    def _v_nft_apply(self, ruleset: str) -> dict[str, Any]:
        # Validate first, then apply, so a malformed file cannot replace working rules.
        self._run_nft(["-c", "-f", "-"], input_text=ruleset)
        self._run_nft(["-f", "-"], input_text=ruleset)
        return {"applied": True}

    def _v_nft_list(self) -> dict[str, Any]:
        out = self._run_nft(["list", "ruleset"])
        listed = json.loads(self._run_nft(["-j", "list", "ruleset"]) or "{}")
        sets = {
            found["name"]: [e for e in found.get("elem", []) if isinstance(e, str)]
            for found in (entry.get("set") for entry in listed.get("nftables", []))
            if found and (found["family"], found["table"]) == ("bridge", "sentrypi_pre")
        }
        return {"rules": [line for line in out.splitlines() if line.strip()], "sets": sets}

    def _v_nft_block_mac(self, mac: str) -> dict[str, Any]:
        self._element("bridge", "sentrypi_pre", "blocked_macs", mac, add=True)
        return {"mac": mac, "action": "add"}

    def _v_nft_unblock_mac(self, mac: str) -> dict[str, Any]:
        self._element("bridge", "sentrypi_pre", "blocked_macs", mac, add=False)
        return {"mac": mac, "action": "delete"}

    def _v_nft_block_ip(self, ip: str) -> dict[str, Any]:
        self._element("bridge", "sentrypi_pre", "blocked_ips", ip, add=True)
        return {"ip": ip, "action": "add"}

    def _v_nft_unblock_ip(self, ip: str) -> dict[str, Any]:
        self._element("bridge", "sentrypi_pre", "blocked_ips", ip, add=False)
        return {"ip": ip, "action": "delete"}

    def _v_nft_rate_limit(self, ip: str, kbps: int) -> dict[str, Any]:
        if int(kbps) <= 0:
            raise ValueError("kbps must be positive")
        # The shipped ruleset applies its configured ceiling to members of this set.
        self._element("bridge", "sentrypi_pre", "rate_limited_ips", ip, add=True)
        return {"ip": ip, "kbps": int(kbps)}

    def _v_nft_unrate_limit(self, ip: str) -> dict[str, Any]:
        self._element("bridge", "sentrypi_pre", "rate_limited_ips", ip, add=False)
        return {"ip": ip, "kbps": 0}

    def _v_dns_block(self, domain: str) -> dict[str, Any]:
        raise HalUnavailable(
            "DNS blocking is not implemented in the isolated namespace lab; refusing to "
            "modify the host dnsmasq configuration",
            operation="dns.block",
        )

    def _v_dns_unblock(self, domain: str) -> dict[str, Any]:
        raise HalUnavailable(
            "DNS unblocking is not implemented in the isolated namespace lab",
            operation="dns.unblock",
        )

    def _v_dnsmasq_reload(self) -> dict[str, Any]:
        raise HalUnavailable(
            "dnsmasq reload is not implemented in the isolated namespace lab",
            operation="dnsmasq.reload",
        )

    def _v_link_set(self, iface: str, up: bool = True) -> dict[str, Any]:
        self._run([self.ip_bin, "-n", self.namespace, "link", "set", iface, "up" if up else "down"])
        return {"iface": iface}

    def _v_addr_flush(self, iface: str) -> dict[str, Any]:
        self._run([self.ip_bin, "-n", self.namespace, "addr", "flush", "dev", iface])
        return {"iface": iface}

    def _v_ap_start(self, ssid: str) -> dict[str, Any]:
        raise HalUnavailable("AP mode is not available in the lab", operation="ap.start")

    def _v_ap_stop(self) -> dict[str, Any]:
        return {"stopped": True}


def build(settings: Any, scenario: Any = None) -> HalBundle:
    """Build the lab bundle: real drivers, netns-scoped privilege."""
    from pathlib import Path

    from sentrypi.hal.interfaces import PacketMeta, PacketSource  # noqa: F401 - re-exported for typing
    from sentrypi.hal.mock.drivers import Faults, MockPacketSource
    from sentrypi.hal.real.capture import BridgeCapture
    from sentrypi.hal.real.drivers import (
        KernelBridge,
        NmapScanner,
        PiAccessPoint,
        PiHealth,
        PiIdentity,
        SystemdWatchdog,
    )
    from sentrypi.sim.scenarios import load_scenario

    profile = settings.hardware_profile()
    profile.setdefault("bridge", {})["bridge_if"] = profile["bridge"].get("bridge_if", "br0")
    runner = LocalNetnsRunner(namespace=getattr(settings, "lab_namespace", "sentry"))

    packet_source: PacketSource
    if getattr(settings, "lab_replay", False):
        # Asked for: the *bridge* is real but the *traffic* is scripted.
        if isinstance(scenario, str):
            scenario = load_scenario(scenario, Path(settings.data_dir) / "scenarios")
        if scenario is None:
            scenario = load_scenario("quiet_home")
        packet_source = MockPacketSource(_traffic(scenario), Faults.from_scenario(scenario))
    else:
        packet_source = BridgeCapture(
            interface=getattr(settings, "capture_interface", None) or profile["bridge"]["bridge_if"]
        )

    return HalBundle(
        mode="lab",
        packet_source=packet_source,
        bridge=KernelBridge(profile["bridge"], runner),  # type: ignore[arg-type]
        health=PiHealth(profile, data_dir=str(settings.data_dir)),
        watchdog=SystemdWatchdog(),
        identity=PiIdentity(profile),
        access_point=PiAccessPoint(profile),
        scanner=NmapScanner(),
        profile=profile,
    )


def _traffic(scenario: Any) -> Any:
    from sentrypi.hal.mock.generator import SyntheticTraffic

    return SyntheticTraffic(scenario)
