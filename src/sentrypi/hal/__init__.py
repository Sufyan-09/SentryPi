"""M02 — HAL loader (D-01, D-02, D-06).

``SENTRYPI_HAL`` selects the bundle:

===========  ==========================================================
 ``mock``     Laptop default. Deterministic drivers, scripted traffic.
 ``lab``      Debian VM with network namespaces. Real kernel, real nft.
 ``real``     Raspberry Pi 5. Privileged helper + AF_PACKET capture.
===========  ==========================================================

Note the direction of the dependency: ``hal`` may import anything it likes, and
nothing outside ``hal`` may import ``hal.real``, ``hal.mock`` or ``hal.lab``
directly. Callers take a ``HalBundle`` and use the Protocols.
"""

from __future__ import annotations

from typing import Any

from sentrypi.hal.interfaces import (
    AccessPointController,
    BridgeController,
    BridgeState,
    DeviceIdentity,
    HalBundle,
    HealthReading,
    NetworkScanner,
    PacketMeta,
    PacketSource,
    ServiceAnnouncement,
    SystemHealth,
    Watchdog,
)

__all__ = [
    "AccessPointController",
    "BridgeController",
    "BridgeState",
    "DeviceIdentity",
    "HalBundle",
    "HealthReading",
    "NetworkScanner",
    "PacketMeta",
    "PacketSource",
    "ServiceAnnouncement",
    "SystemHealth",
    "Watchdog",
    "load_hal",
]


def load_hal(settings: Any, scenario: Any = None) -> HalBundle:
    """Build the HAL bundle for the configured mode.

    Imports are inside the branches so a laptop never imports the Pi's drivers, and the Pi never
    imports the mock's scenario library into its production path.
    """
    mode = getattr(settings, "hal", "mock")
    if mode == "real":
        from sentrypi.hal.real import build

        return build(settings, scenario)
    if mode == "lab":
        from sentrypi.hal.lab import build

        return build(settings, scenario)
    if mode == "mock":
        from sentrypi.hal.mock import build

        return build(settings, scenario)
    raise ValueError(f"unknown SENTRYPI_HAL mode: {mode!r} (expected mock | lab | real)")
