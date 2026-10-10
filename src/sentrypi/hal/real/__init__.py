"""Real HAL bundle — Raspberry Pi 5 production drivers (file 05 §9).

Import-safe on Windows/macOS: Scapy and the kernel tools are imported lazily inside
the driver methods, so ``import sentrypi.hal.real`` never fails on a laptop. Missing
capabilities raise ``HalUnavailable`` at call time, which is what the API surfaces.
"""

from __future__ import annotations

from typing import Any

from sentrypi.hal.interfaces import HalBundle
from sentrypi.hal.real.drivers import (
    KernelBridge,
    PiAccessPoint,
    PiHealth,
    PiIdentity,
    PrivilegedHelperClient,
    ScapyPacketSource,
    SystemdWatchdog,
    NmapScanner,
)

__all__ = [
    "KernelBridge",
    "NmapScanner",
    "PiAccessPoint",
    "PiHealth",
    "PiIdentity",
    "PrivilegedHelperClient",
    "ScapyPacketSource",
    "SystemdWatchdog",
    "build",
]


def build(settings: Any, scenario: Any = None) -> HalBundle:
    profile = settings.hardware_profile()
    bridge_cfg = profile.get("bridge", {})
    helper = PrivilegedHelperClient(socket_path=getattr(settings, "helper_socket", "/run/sentrypi/helper.sock"))
    return HalBundle(
        mode="real",
        packet_source=ScapyPacketSource(interface=bridge_cfg.get("bridge_if", "br0")),
        bridge=KernelBridge(bridge_cfg, helper),
        health=PiHealth(profile, data_dir=str(settings.data_dir)),
        watchdog=SystemdWatchdog(),
        identity=PiIdentity(profile),
        access_point=PiAccessPoint(profile),
        scanner=NmapScanner(),
        profile=profile,
    )
