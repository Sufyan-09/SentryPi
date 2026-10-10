"""Mock HAL bundle — the default on a laptop (file 02, Option A)."""

from __future__ import annotations

from typing import Any

from sentrypi.hal.interfaces import HalBundle
from sentrypi.hal.mock.drivers import (
    Faults,
    MockAccessPoint,
    MockBridge,
    MockHealth,
    MockIdentity,
    MockPacketSource,
    MockScanner,
    MockWatchdog,
)
from sentrypi.hal.mock.generator import SyntheticTraffic
from sentrypi.sim.scenarios import Scenario, load_scenario

__all__ = [
    "Faults",
    "MockAccessPoint",
    "MockBridge",
    "MockHealth",
    "MockIdentity",
    "MockPacketSource",
    "MockScanner",
    "MockWatchdog",
    "SyntheticTraffic",
    "build",
]


def build(
    settings: Any,
    scenario: Scenario | str | None = None,
    faults: Faults | None = None,
) -> HalBundle:
    """Construct the mock bundle.

    ``scenario`` may be a name, a path or a loaded ``Scenario``; when omitted the
    quiet-building scenario is used so the app always has *something* to show.
    """
    profile = settings.hardware_profile()
    if isinstance(scenario, str):
        scenario = load_scenario(scenario, settings.data_dir / "scenarios")
    if scenario is None:
        scenario = load_scenario("quiet_home")

    faults = faults or Faults.from_scenario(scenario)
    traffic = SyntheticTraffic(scenario)

    identity = MockIdentity(
        serial=profile.get("identity", {}).get("fixed_serial") or "DEV000000000000"
    )
    return HalBundle(
        mode="mock",
        packet_source=MockPacketSource(traffic, faults),
        bridge=MockBridge(profile, faults),
        health=MockHealth(faults),
        watchdog=MockWatchdog(),
        identity=identity,
        access_point=MockAccessPoint(),
        scanner=MockScanner(faults),
        profile=profile,
    )
