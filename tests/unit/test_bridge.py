"""M03 — bridge manager and the 90-second watchdog (T-BR-01…T-BR-03)."""

from __future__ import annotations

import threading
import time

import pytest

from sentrypi.hal.errors import HalError
from sentrypi.hal.mock import Faults, build
from sentrypi.services.bridge.manager import BridgeManager, BridgeState
from sentrypi.sim.scenarios import load_scenario


def make(settings, faults=()):
    bundle = build(settings, load_scenario("quiet_home"), Faults(list(faults)))
    manager = BridgeManager(
        bundle.bridge, bundle.watchdog,
        wan_if="mock-wan0", lan_if="mock-lan0", watchdog_s=2,
    )
    return manager, bundle


class TestBridgeLifecycle:
    def test_t_br_01_verified_bridge_reaches_active_and_disarms(self, settings):
        manager, bundle = make(settings)
        report = manager.activate()
        assert report.state is BridgeState.ACTIVE
        assert report.verified is True
        assert manager.state is BridgeState.ACTIVE
        assert bundle.watchdog.armed is False, "a verified bridge must not leave a timer armed"
        assert report.members == ["mock-wan0", "mock-lan0"]

    def test_t_br_02_unverifiable_bridge_rolls_back_and_notifies(self, settings):
        events = []
        manager, bundle = make(settings, ["bridge.verify_fail"])
        manager.on_event = lambda event, payload: events.append((event, payload))

        started = time.monotonic()
        report = manager.activate()
        elapsed = time.monotonic() - started

        assert report.state is BridgeState.ROLLED_BACK
        assert report.verified is False
        assert elapsed < 90, f"rollback took {elapsed:.1f}s; FR-02 requires <= 90s"
        assert [c["op"] for c in bundle.bridge.calls_of("remove")] == ["remove"]
        assert events and events[-1][0] == "bridge.rolled_back"
        assert "verification" in events[-1][1]["reason"]

    def test_t_br_03_exception_during_create_still_rolls_back(self, settings):
        manager, bundle = make(settings, ["bridge.create_error"])
        report = manager.activate()
        assert report.state is BridgeState.ROLLED_BACK
        assert report.errors
        assert bundle.bridge.removed is True

    def test_unexpected_exception_is_also_rolled_back(self, settings):
        """Rollback must cover bugs, not just the failure modes we anticipated."""
        manager, bundle = make(settings)

        def explode(*_args, **_kwargs):
            raise RuntimeError("a bug in the probe path")

        bundle.bridge.verify = explode  # type: ignore[method-assign]
        report = manager.activate()
        assert report.state is BridgeState.ROLLED_BACK
        assert any("RuntimeError" in error for error in report.errors)
        assert bundle.bridge.removed is True

    def test_deactivation_removes_the_bridge_but_keeps_management(self, settings):
        manager, bundle = make(settings)
        manager.activate()
        manager.deactivate()
        assert manager.state is BridgeState.ROLLED_BACK
        assert bundle.bridge.removed is True
        # FR-30: the management interface is not a bridge member, so it is untouched.
        assert "mock-mgmt0" not in bundle.bridge.state().member_interfaces

    def test_rollback_failure_is_escalated_not_swallowed(self, settings):
        manager, bundle = make(settings, ["bridge.verify_fail"])

        def explode():
            raise HalError("kernel said no", operation="bridge.remove")

        bundle.bridge.remove = explode  # type: ignore[method-assign]
        report = manager.activate()
        assert report.state is BridgeState.FAILED
        assert report.rollback_failed is True
        assert manager.state is BridgeState.FAILED


class TestWatchdog:
    def test_watchdog_fires_when_verification_hangs(self, settings):
        """It waits for the event. How late a busy machine runs a timer is not promised (OBS-19C-03)."""
        manager, bundle = make(settings)
        fired, rolled_back = [], threading.Event()

        def on_event(event, _payload):
            fired.append((event, time.monotonic()))
            if event == "bridge.rolled_back":
                rolled_back.set()

        manager.on_event = on_event

        def hang(*_args, **_kwargs):
            time.sleep(3)
            return False

        bundle.bridge.verify = hang  # type: ignore[method-assign]
        armed = time.monotonic()
        bundle.watchdog.arm(1, manager._on_watchdog_expiry)  # noqa: SLF001
        assert rolled_back.wait(30), "it never fired"
        assert bundle.watchdog.expiries == 1
        when = dict(fired)["bridge.rolled_back"] - armed
        assert when > 0.9, "and not before its time"

    def test_arm_then_disarm_leaves_no_timer_running(self, settings):
        _manager, bundle = make(settings)
        bundle.watchdog.arm(30, lambda: None)
        assert bundle.watchdog.armed is True
        bundle.watchdog.disarm()
        assert bundle.watchdog.armed is False


class TestRemediationRouting:
    def test_actions_route_through_the_bridge(self, settings):
        manager, bundle = make(settings)
        manager.apply_remediation("block_mac", "B8:27:EB:11:22:33")
        manager.apply_remediation("rate_limit", "192.168.50.21", kbps=128)
        manager.rollback_remediation("block_mac", "B8:27:EB:11:22:33")
        assert bundle.bridge.blocked_macs == set()
        assert bundle.bridge.rate_limits["192.168.50.21"] == 128

    def test_unknown_action_is_refused(self, settings):
        manager, _bundle = make(settings)
        with pytest.raises(HalError):
            manager.apply_remediation("set_firewall_off", "x")

    def test_actions_without_a_rollback_are_refused(self, settings):
        manager, _bundle = make(settings)
        with pytest.raises(HalError):
            manager.rollback_remediation("reboot", "x")

    def test_status_is_always_reportable(self, settings):
        manager, _bundle = make(settings)
        status = manager.status()
        assert status["state"] == "init"
        assert "watchdog_armed" in status and "members" in status


def test_ruleset_path_points_at_the_shipped_ruleset(repo_root):
    from sentrypi.services.bridge.manager import BRIDGE_RULESET_PATH

    assert (repo_root / BRIDGE_RULESET_PATH).exists(), (
        "BRIDGE_RULESET_PATH must name a ruleset that actually ships"
    )
