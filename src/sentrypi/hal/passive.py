"""The bridge of an appliance that has none: it only listens (``SENTRYPI_TOPOLOGY=passive``).

Every other bridge driver reaches the kernel or the privileged helper. In a passive placement
that must not happen by any route, so the driver itself is replaced. The API and the
remediation service refuse such requests with a better explanation; this is what makes sure.
"""

from __future__ import annotations

from typing import Any

from sentrypi.hal.errors import HalUnavailable
from sentrypi.hal.interfaces import BridgeState


class NoBridge:
    """A ``BridgeController`` that changes nothing and contacts nothing."""

    @staticmethod
    def _refuse(operation: str) -> HalUnavailable:
        return HalUnavailable("SentryPi only listens here (passive placement)", operation=operation)

    def create(self, wan_if: str, lan_if: str) -> None:
        raise self._refuse("bridge.create")

    def verify(self, timeout_s: int = 90) -> bool:
        return False

    def remove(self) -> None:
        raise self._refuse("bridge.remove")

    def state(self) -> BridgeState:
        return BridgeState(name="", exists=False, member_interfaces=[], has_ip=False, detail="passive placement")

    def load_ruleset(self, path: str) -> None:
        raise self._refuse("bridge.load_ruleset")

    def block_mac(self, mac: str) -> None:
        raise self._refuse("bridge.block_mac")

    def unblock_mac(self, mac: str) -> None:
        raise self._refuse("bridge.unblock_mac")

    def block_ip(self, ip: str) -> None:
        raise self._refuse("bridge.block_ip")

    def unblock_ip(self, ip: str) -> None:
        raise self._refuse("bridge.unblock_ip")

    def rate_limit(self, ip: str, kbps: int) -> None:
        raise self._refuse("bridge.rate_limit")

    def unrate_limit(self, ip: str) -> None:
        raise self._refuse("bridge.unrate_limit")

    def dns_block(self, domain: str) -> None:
        raise self._refuse("bridge.dns_block")

    def unblock_dns(self, domain: str) -> None:
        raise self._refuse("bridge.unblock_dns")

    def list_rules(self) -> list[dict[str, Any]]:
        return []

    def active_blocks(self) -> set[tuple[str, str]]:
        return set()
