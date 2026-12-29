"""M19 — system health and self-protection (FR-26, FR-28, NFR-07).

An appliance that silently degrades stops detecting without telling anyone. The
checks here exist so that "the Pi is too hot to keep up" becomes a visible event
rather than a mysterious gap in the alert feed.

Each check is idempotent within a cooldown, so a Pi that is hot for an hour produces
one alert and not sixty. Every check is optional: on a laptop the thermals are absent
and the check reports ``unknown`` rather than failing (HIL-04 covers the real device).
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from typing import Any

from sentrypi.core.ids import new_id
from sentrypi.core.models import Alert, Detection, Severity
from sentrypi.hal.errors import HalError
from sentrypi.hal.interfaces import SystemHealth
from sentrypi.services.llm.templates import render_template

log = logging.getLogger(__name__)

TEMP_WARN_C = 80.0
TEMP_CRITICAL_C = 85.0
THROTTLE_BITS = {
    0: "under-voltage detected",
    1: "ARM frequency capped",
    2: "currently throttled",
    3: "soft temperature limit active",
    16: "under-voltage has occurred",
    17: "ARM frequency capping has occurred",
    18: "throttling has occurred",
    19: "soft temperature limit has occurred",
}


@dataclass
class HealthSnapshot:
    reading: dict[str, Any]
    alerts: list[Detection]
    self_protection: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "reading": self.reading,
            "self_protection": self.self_protection,
            "alerts": [d.alert.to_dict() for d in self.alerts],
        }


class HealthMonitor:
    def __init__(
        self,
        health: SystemHealth,
        *,
        disk_warn_pct: float = 80.0,
        disk_prune_pct: float = 90.0,
        cooldown_s: int = 1800,
    ) -> None:
        self.health = health
        self.disk_warn_pct = disk_warn_pct
        self.disk_prune_pct = disk_prune_pct
        self.cooldown_s = cooldown_s
        self._last: dict[str, float] = {}
        self._degraded = False

    # ------------------------------------------------------------------
    def check(self, now: float, *, emit_alerts: bool = True) -> HealthSnapshot:
        """Read health; ``emit_alerts=False`` makes it a pure read (no cooldown reset)."""
        alerts: list[Detection] = []
        reading: dict[str, Any] = {}
        self._degraded = False

        try:
            r = self.health.read()
            reading = {
                "cpu_temp_c": None if r.cpu_temp_c is None else round(r.cpu_temp_c, 1),
                "throttled": r.throttled,
                "throttled_flags": r.throttled_flags,
                "disk_used_pct": round(r.disk_used_pct, 1),
                "fan_rpm": r.fan_rpm,
                "uptime_s": round(r.uptime_s, 1),
                "load_avg": r.load_avg,
            }
        except HalError as exc:
            log.debug("health reading unavailable: %s", exc)
            self._degraded = True
            return HealthSnapshot(reading={"unavailable": str(exc)}, alerts=[], self_protection={})

        temp = reading["cpu_temp_c"]
        disk = float(reading["disk_used_pct"])
        if emit_alerts:
            if temp is None:
                pass  # no sensor, as on a virtual machine
            elif temp >= TEMP_CRITICAL_C:
                alerts.extend(self._temp_alert(now, temp, Severity.HIGH))
            elif temp >= TEMP_WARN_C:
                alerts.extend(self._temp_alert(now, temp, Severity.MEDIUM))

            if reading["throttled"]:
                alerts.extend(self._throttle_alert(now, int(reading["throttled_flags"])))

            if disk >= self.disk_warn_pct:
                severity = Severity.HIGH if disk >= self.disk_prune_pct else Severity.MEDIUM
                alerts.extend(self._disk_alert(now, disk, severity))

        return HealthSnapshot(reading=reading, alerts=alerts, self_protection=self.self_protection())

    # ------------------------------------------------------------------
    def self_protection(self) -> dict[str, Any]:
        """FR-26: report the hardening state rather than asserting it is fine."""
        boot_ro = None
        luks = None
        try:
            boot_ro = self.health.boot_is_read_only()
        except HalError as exc:
            log.debug("boot read-only check failed: %s", exc)
        try:
            luks = self.health.luks_status()
        except HalError as exc:
            log.debug("LUKS status check failed: %s", exc)
        return {
            "boot_read_only": boot_ro,
            "boot_read_only_state": (
                "enforced" if boot_ro else "writable (setup mode)" if boot_ro is False else "unknown"
            ),
            "luks": luks,
            "luks_state": (
                "encrypted"
                if luks and luks.get("encrypted")
                else "not encrypted"
                if luks
                else "unknown (OQ-03 undecided)"
            ),
        }

    def degraded(self) -> bool:
        return self._degraded

    def reading_disk(self) -> float | None:
        """Best-effort disk percentage; ``None`` when the platform cannot report it."""
        try:
            return float(self.health.disk_used_pct())
        except HalError:
            return None
        except Exception:  # noqa: BLE001 - mocks and exotic platforms
            log.debug("disk usage unavailable", exc_info=True)
            return None

    def summary(self) -> dict[str, Any]:
        """Status payload. Must not emit alerts or consume a cooldown slot."""
        try:
            snapshot = self.check(time.time(), emit_alerts=False)
        except Exception:  # noqa: BLE001
            return {"available": False}
        return {
            "available": "unavailable" not in snapshot.reading,
            "reading": snapshot.reading,
            "self_protection": snapshot.self_protection,
        }

    # ------------------------------------------------------------------
    def _cooled(self, key: str, now: float) -> bool:
        last = self._last.get(key)
        if last is not None and (now - last) < self.cooldown_s:
            return False
        self._last[key] = now
        return True

    def _temp_alert(self, now: float, temp: float, severity: Severity) -> list[Detection]:
        if not self._cooled("thermal", now):
            return []
        alert = Alert(
            alert_id=new_id("al-"),
            ts=now,
            severity=severity,
            title=f"Appliance running hot ({temp:.0f} °C)",
            description=(
                "The appliance is above its safe operating temperature and may reduce "
                "performance to protect itself, which can cause it to miss network activity."
            ),
            source="health",
            rule_id="HEALTH-01",
            evidence={"cpu_temp_c": temp, "threshold": TEMP_WARN_C},
            dedup_key="health|thermal",
        )
        alert.translation = render_template(alert)
        alert.translation_status = "done"
        return [Detection(alert=alert, dedup_key=alert.dedup_key or "health|thermal")]

    def _throttle_alert(self, now: float, flags: int) -> list[Detection]:
        if not self._cooled("throttle", now):
            return []
        causes = [label for bit, label in THROTTLE_BITS.items() if flags & (1 << bit)]
        alert = Alert(
            alert_id=new_id("al-"),
            ts=now,
            severity=Severity.HIGH,
            title="Appliance is throttling",
            description="The appliance reported throttling: " + (", ".join(causes) or "reason unknown"),
            source="health",
            rule_id="HEALTH-03",
            evidence={"throttled_flags": flags, "causes": causes},
            dedup_key="health|throttle",
        )
        alert.translation = (
            "WHAT HAPPENED: The appliance had to slow itself down to stay within safe limits.\n"
            "WHY IT MATTERS: While it is slowed down it can miss activity on your network.\n"
            "WHAT TO DO: Check the power supply and that the cooling fan is not blocked.\n"
            f"Technical detail: throttled_flags=0x{flags:x}"
        )
        alert.translation_status = "done"
        return [Detection(alert=alert, dedup_key=alert.dedup_key or "health|throttle")]

    def _disk_alert(self, now: float, pct: float, severity: Severity) -> list[Detection]:
        if not self._cooled("disk", now):
            return []
        alert = Alert(
            alert_id=new_id("al-"),
            ts=now,
            severity=severity,
            title=f"Storage {pct:.0f}% full",
            description=(
                "Storage is above the configured threshold. Older records are pruned to keep "
                "the appliance running."
            ),
            source="health",
            rule_id="HEALTH-02",
            evidence={"disk_used_pct": pct, "warn": self.disk_warn_pct, "prune": self.disk_prune_pct},
            dedup_key="health|disk",
        )
        alert.translation = render_template(alert)
        alert.translation_status = "done"
        return [Detection(alert=alert, dedup_key=alert.dedup_key or "health|disk")]
