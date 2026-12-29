"""M19 — health and self-protection (T-HL-01, FR-26)."""

from __future__ import annotations

import pytest

from sentrypi.core.models import Severity

NOW = 1_700_000_000.0


@pytest.fixture
def monitor(settings):
    from sentrypi.hal.mock import Faults, build
    from sentrypi.services.health.monitor import HealthMonitor

    def _make(*faults: str):
        bundle = build(settings, None, Faults(list(faults)))
        return HealthMonitor(bundle.health, disk_warn_pct=80.0, disk_prune_pct=90.0)

    return _make


def test_t_hl_01_a_hot_full_disk_is_a_critical_alert(monitor):
    health = monitor("thermal=88", "disk=91")
    snapshot = health.check(NOW)
    rules = {d.alert.rule_id for d in snapshot.alerts}
    assert "HEALTH-01" in rules, "88 C is past the critical threshold"
    assert "HEALTH-02" in rules, "91% disk is past the prune threshold"
    for detection in snapshot.alerts:
        assert detection.alert.severity is Severity.HIGH
        assert detection.alert.rule_id.startswith("HEALTH-")


def test_the_same_fault_does_not_flood_the_feed(monitor):
    health = monitor("thermal=88", "disk=91")
    first = health.check(NOW)
    assert first.alerts, "the first reading must raise the alarm"
    second = health.check(NOW + 60)
    assert second.alerts == [], "cooldown: one alert per problem, not sixty"


def test_the_status_probe_cannot_consume_the_alert_slot(monitor):
    """``/api/v1/status`` reads health on every poll.

    It used to call ``check(0.0)``, which both emitted alerts and consumed the
    cooldown slot, so a dashboard poll could silence the real thermal alert.
    """
    health = monitor("thermal=88", "disk=91")
    summary = health.summary()
    assert summary["available"] is True
    assert summary["reading"]["cpu_temp_c"] == 88

    first = health.check(NOW)
    assert first.alerts, "the status read must not have used up the cooldown"


def test_a_normal_reading_is_silent(monitor):
    snapshot = monitor().check(NOW)
    assert snapshot.alerts == []
    assert snapshot.reading["cpu_temp_c"] < 80


def test_self_protection_reports_the_truth_not_a_green_tick(monitor):
    snapshot = monitor().check(NOW)
    protection = snapshot.self_protection
    assert "boot_read_only" in protection and "luks" in protection
    assert "management_interface_separate" not in protection, "it was never measured"
    assert protection["luks_state"]  # never blank: OQ-03 is undecided, say so


def test_an_unavailable_sensor_degrades_instead_of_raising():
    """A laptop with no thermal zone reports `unknown`, it does not explode."""
    from sentrypi.hal.errors import HalUnavailable
    from sentrypi.services.health.monitor import HealthMonitor

    class NoSensors:
        def read(self):
            raise HalUnavailable("no thermal zone", operation="health.read")

        def boot_is_read_only(self):
            raise HalUnavailable("no sysfs", operation="health.boot")

        def luks_status(self):
            raise HalUnavailable("no cryptsetup", operation="health.luks")

    health = HealthMonitor(NoSensors())
    snapshot = health.check(NOW)
    assert snapshot.alerts == []
    assert "unavailable" in snapshot.reading
    assert health.degraded() is True
