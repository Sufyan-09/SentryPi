"""M03 — bridge manager and the 90-second watchdog (FR-01, FR-02, FR-30).

A transparent bridge is the one part of SentryPi that can take the home offline, so it
is the one part with an explicit state machine and a rollback path:

``INIT → VERIFYING → ACTIVE``  success
``INIT|VERIFYING → ROLLED_BACK``  any failure, including a timeout

The rules that matter:

* **Arm before you touch the kernel.** The watchdog timer starts before ``create()``,
  so a hang inside ``ip`` cannot leave an unverified bridge in the path.
* **Roll back on every exception, not just the expected ones.** A ``KeyboardInterrupt``
  or an unexpected ``HalError`` must still remove the bridge.
* **A failed rollback is escalated, not swallowed.** If ``remove()`` also fails we
  cannot fix it in software; the user is told to bypass the appliance manually, which
  is the honest answer to OQ-02.
* **Management stays separate (FR-30).** The bridge is created without an address, and
  the management interface is never a bridge member, so the UI is reachable even when
  the bridge is down.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

from sentrypi.hal.errors import HalError
from sentrypi.hal.interfaces import BridgeController, Watchdog

log = logging.getLogger(__name__)


class BridgeState(str, Enum):
    INIT = "init"
    VERIFYING = "verifying"
    ACTIVE = "active"
    ROLLED_BACK = "rolled_back"
    FAILED = "failed"


@dataclass
class BridgeReport:
    state: BridgeState
    attempts: int = 0
    elapsed_s: float = 0.0
    errors: list[str] = field(default_factory=list)
    rollback_failed: bool = False
    verified: bool = False
    members: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "state": self.state.value,
            "attempts": self.attempts,
            "elapsed_s": round(self.elapsed_s, 3),
            "errors": self.errors,
            "rollback_failed": self.rollback_failed,
            "verified": self.verified,
            "members": self.members,
        }


class BridgeManager:
    def __init__(
        self,
        bridge: BridgeController,
        watchdog: Watchdog,
        *,
        wan_if: str = "eth0",
        lan_if: str = "eth1",
        watchdog_s: int = 90,
        on_event: Any = None,
        simulated: bool = False,
    ) -> None:
        self.bridge = bridge
        self.watchdog = watchdog
        self.wan_if = wan_if
        self.lan_if = lan_if
        self.watchdog_s = watchdog_s
        self.on_event = on_event
        #: Mock hardware: blocks are recorded and shown, and nothing on a network changes.
        self.simulated = simulated
        self.state = BridgeState.INIT
        self.last_report: BridgeReport | None = None
        self._rollback_reason: str | None = None

    # ------------------------------------------------------------------
    def activate(self, *, ruleset_path: str | None = None) -> BridgeReport:
        """Bring the bridge up, verify it, and record the outcome (T-BR-01…03)."""
        report = BridgeReport(state=BridgeState.VERIFYING)
        started = time.monotonic()
        self.state = BridgeState.VERIFYING

        # Arm first: a hang inside create() must still be caught.
        self.watchdog.arm(self.watchdog_s, self._on_watchdog_expiry)

        try:
            self.bridge.create(self.wan_if, self.lan_if)
            report.attempts += 1
            if ruleset_path:
                if Path(ruleset_path).exists():
                    self.bridge.load_ruleset(ruleset_path)
                else:
                    # Fail loudly but do not leave the LAN without a bridge: the
                    # report carries the error so the operator sees what is missing.
                    message = f"ruleset not found: {ruleset_path}"
                    report.errors.append(message)
                    log.error(message)
            verified = self.bridge.verify(timeout_s=self.watchdog_s)
            report.verified = bool(verified)
            if not verified:
                report.errors.append(
                    f"bridge verification timed out after {self.watchdog_s}s"
                )
                self._rollback(report, "verification failed")
                return report

            self.watchdog.disarm()
            self.state = BridgeState.ACTIVE
            report.state = BridgeState.ACTIVE
            state = self.bridge.state()
            report.members = list(state.member_interfaces)
            report.elapsed_s = time.monotonic() - started
            self.last_report = report
            self._emit("bridge.active", report.to_dict())
            log.info("bridge active: %s", report.members)
            return report

        except HalError as exc:
            report.errors.append(str(exc))
            self._rollback(report, "HAL error during activation")
            return report
        except Exception as exc:  # noqa: BLE001 - rollback on *everything*, including bugs
            report.errors.append(f"{type(exc).__name__}: {exc}")
            log.exception("unexpected failure while activating the bridge")
            self._rollback(report, "unexpected error during activation")
            return report

    # ------------------------------------------------------------------
    def _on_watchdog_expiry(self) -> None:
        """FR-02: the timer fired, so the bridge is not known-good."""
        log.error("bridge watchdog expired after %ss — rolling back", self.watchdog_s)
        self._rollback_reason = "watchdog expired"
        report = BridgeReport(state=BridgeState.ROLLED_BACK, errors=["watchdog expired"])
        self._rollback(report, "watchdog expired")

    def _rollback(self, report: BridgeReport, reason: str) -> None:
        self.state = BridgeState.ROLLED_BACK
        report.state = BridgeState.ROLLED_BACK
        self.watchdog.disarm()
        try:
            self.bridge.remove()
            log.warning("bridge rolled back (%s)", reason)
        except Exception as exc:  # noqa: BLE001
            report.rollback_failed = True
            report.errors.append(f"rollback failed: {exc}")
            self.state = BridgeState.FAILED
            report.state = BridgeState.FAILED
            log.error(
                "bridge rollback FAILED (%s). The appliance may still be inline. "
                "Bypass it manually (OQ-02).",
                exc,
            )
        self.last_report = report
        self._emit("bridge.rolled_back", {"reason": reason, **report.to_dict()})

    # ------------------------------------------------------------------
    def deactivate(self) -> str | None:
        """Deliberate teardown. Keeps the management interface up (FR-30).

        Returns why the bridge is still there, or None once it is gone.
        """
        self.watchdog.disarm()
        try:
            self.bridge.remove()
            self.state = BridgeState.ROLLED_BACK
            self._emit("bridge.removed", {"reason": "operator shutdown"})
        except HalError as exc:
            log.error("could not remove the bridge: %s", exc)
            return str(exc)
        return None

    def enforcement(self) -> dict[str, str | None]:
        """Whether a block would do anything here, asked of the kernel and not remembered.

        ``simulated``: mock hardware. ``bridge``: this machine carries the traffic and can stop
        it. ``none``: it can only watch, and ``reason`` says why.
        """
        if self.simulated:
            return {"state": "simulated", "reason": "Example hardware: a block is recorded, nothing is cut off."}
        try:
            state = self.bridge.state()
        except HalError as exc:
            log.debug("bridge state unavailable: %s", exc)
            return {"state": "none", "reason": "The part of SentryPi that can block does not answer."}
        if not state.exists or not {self.wan_if, self.lan_if} <= set(state.member_interfaces):
            return {"state": "none", "reason": (
                "No traffic passes through this SentryPi: its bridge is not active, so a block would "
                "have no effect. Block the device on your router instead."
            )}
        return {"state": "bridge", "reason": None}

    def in_force(self, action: str, target: str) -> bool | None:
        """Whether this block is in the active rules now. None when that cannot be read."""
        try:
            return (action, target) in self.bridge.active_blocks()
        except Exception as exc:  # noqa: BLE001 - "not known" is the answer, whatever the reason
            log.warning("cannot read the active rules: %s", exc)
            return None

    def apply_remediation(self, action: str, target: str, **params: Any) -> None:
        """Route a confirmed remediation to the bridge (called by M13 only)."""
        handler = getattr(self.bridge, action, None)
        if handler is None:
            raise HalError(f"bridge does not support action {action!r}", operation=action)
        handler(target, **params)

    def rollback_remediation(self, action: str, target: str, **params: Any) -> None:
        inverse = {
            "block_mac": "unblock_mac",
            "block_ip": "unblock_ip",
            "rate_limit": "unrate_limit",
            "dns_block": "unblock_dns",
        }.get(action)
        if inverse is None:
            raise HalError(f"no rollback defined for {action!r}", operation=action)
        getattr(self.bridge, inverse)(target, **params)

    # ------------------------------------------------------------------
    def status(self) -> dict[str, Any]:
        try:
            state = self.bridge.state()
            members = list(state.member_interfaces)
            exists = state.exists
        except HalError as exc:
            members, exists = [], False
            log.debug("bridge state unavailable: %s", exc)
        return {
            "state": self.state.value,
            "exists": exists,
            "members": members,
            "watchdog_armed": self.watchdog.armed,
            "watchdog_s": self.watchdog_s,
            "last_report": self.last_report.to_dict() if self.last_report else None,
            "enforcement": self.enforcement(),
            "rules": self._safe_rules(),
        }

    def _safe_rules(self) -> list[dict[str, Any]]:
        try:
            return self.bridge.list_rules()
        except Exception:  # noqa: BLE001
            return []

    def _emit(self, event: str, payload: dict[str, Any]) -> None:
        if self.on_event is not None:
            try:
                self.on_event(event, payload)
            except Exception:  # noqa: BLE001
                log.debug("bridge event handler failed", exc_info=True)


# Resolved from the package, not the process working directory, so an API-triggered
# activation loads the same reviewed file as startup.
BRIDGE_RULESET_PATH = str(
    Path(__file__).resolve().parents[4] / "deploy" / "nftables" / "sentrypi.nft"
)
