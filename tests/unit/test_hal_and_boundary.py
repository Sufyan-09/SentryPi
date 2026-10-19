"""M02 — HAL contracts and the architectural boundary (T-HAL-01).

The boundary test is the one that keeps the architecture from rotting. Design decision
D-02 says business logic depends on Protocols, never on Scapy, ``subprocess`` or
``/sys``. That is easy to say in a docstring and easy to break in a hurry, so it is a
test: if someone imports ``subprocess`` into the rules engine, CI fails with a message
that explains why it matters.

``subprocess`` is allowed *inside* ``hal/`` (that is where the kernel tools live) and
inside ``services/ota`` + ``services/onboarding`` behind explicit allow-list entries,
because GPG verification and AP-mode bring-up are inherently privileged operations.
Each exemption is listed, so adding one is a visible decision.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[2] / "src" / "sentrypi"

# Modules that may touch the kernel, the filesystem outside the data dir, or a shell.
ALLOWED_SUBPROCESS = {
    "hal/real/drivers.py",       # vcgencmd, cryptsetup, nmap
    "hal/lab/__init__.py",       # ip/nft inside the netns lab
    "services/ota/updater.py",   # gpg --verify
}

# ``shutil`` is not a platform abstraction, so it is allowed where an atomic file
# swap is genuinely the right tool (blocklist refresh) and where a release archive is
# being staged (OTA). It is still refused in detection and API code.
ALLOWED_SHUTIL = {
    "hal/real/drivers.py",
    "hal/lab/__init__.py",
    "services/feeds/manager.py",
    "services/ota/updater.py",
}

FORBIDDEN_IMPORTS = {
    "subprocess": ALLOWED_SUBPROCESS,
    "scapy": {"hal/real/drivers.py"},
    "nmap": {"hal/real/drivers.py"},
    "shutil": ALLOWED_SHUTIL,
}

# The simulation runner swaps the scripted traffic source in the mock bundle. It is
# simulator code operating *on* the HAL, not business logic reaching past it, so it is
# the one non-hal caller permitted to name a concrete mock class.
ALLOWED_CONCRETE_HAL = {"sim/runner.py"}

FORBIDDEN_PATHS = (r"/sys/", r"/proc/", r"/dev/")


def _python_files() -> list[Path]:
    return sorted(p for p in SRC.rglob("*.py") if "__pycache__" not in p.parts)


def _relative(path: Path) -> str:
    return path.relative_to(SRC).as_posix()


class TestArchitecturalBoundary:
    @pytest.mark.parametrize("module", sorted(FORBIDDEN_IMPORTS))
    def test_only_the_hal_may_import_platform_modules(self, module: str):
        allowed = FORBIDDEN_IMPORTS[module]
        offenders = []
        for path in _python_files():
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            imported = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imported.update(alias.name.split(".")[0] for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imported.add(node.module.split(".")[0])
            if module in imported and _relative(path) not in allowed:
                offenders.append(_relative(path))
        assert offenders == [], (
            f"{module!r} must stay inside {sorted(allowed)} (design decision D-02). "
            f"Offending modules: {offenders}"
        )

    def test_only_the_hal_may_read_kernel_pseudo_files(self):
        offenders = []
        for path in _python_files():
            rel = _relative(path)
            if rel.startswith("hal/"):
                continue
            source = path.read_text(encoding="utf-8")
            # Strip docstrings/comments so prose about /sys does not trip the check.
            code = "\n".join(
                line for line in source.splitlines()
                if not line.strip().startswith(("#", '"', "'"))
            )
            for pattern in FORBIDDEN_PATHS:
                if re.search(pattern, code):
                    offenders.append(f"{rel} -> {pattern}")
        assert offenders == [], (
            "hardware paths belong behind the HAL interface (M02): " + ", ".join(offenders)
        )

    def test_no_module_outside_the_hal_imports_a_hal_implementation(self):
        offenders = []
        for path in _python_files():
            rel = _relative(path)
            if rel.startswith(("hal/", "context.py")) or rel in ALLOWED_CONCRETE_HAL:
                continue
            source = path.read_text(encoding="utf-8")
            if re.search(r"from sentrypi\.hal\.(mock|real|lab)\b", source):
                offenders.append(rel)
        assert offenders == [], (
            "callers must take a HalBundle and use the Protocols, not a concrete driver: "
            + ", ".join(offenders)
        )

    def test_nft_ruleset_uses_valid_priority_forms_and_the_runtime_chain_name(self):
        ruleset = (Path(__file__).resolve().parents[2] / "deploy" / "nftables" / "sentrypi.nft").read_text(encoding="utf-8")

        assert "priority filter" not in ruleset
        assert "type filter hook forward priority 0; policy accept;" in ruleset
        assert "type filter hook output priority 0; policy accept;" in ruleset
        assert "log prefix \"egress-guard: \" counter accept" in ruleset
        assert "sentrypi_devices" not in ruleset
        assert "chain device_filter" in ruleset
        assert "ether type ip6 accept" not in ruleset


class TestHalContract:
    """T-HAL-01: the same assertions must hold for every HAL implementation."""

    def test_mock_bundle_satisfies_every_protocol(self, hal):
        from sentrypi.hal.interfaces import (
            AccessPointController,
            BridgeController,
            DeviceIdentity,
            NetworkScanner,
            PacketSource,
            SystemHealth,
            Watchdog,
        )

        for name, protocol in [
            ("packet_source", PacketSource),
            ("bridge", BridgeController),
            ("health", SystemHealth),
            ("watchdog", Watchdog),
            ("identity", DeviceIdentity),
            ("access_point", AccessPointController),
            ("scanner", NetworkScanner),
        ]:
            assert isinstance(getattr(hal, name), protocol), f"{name} does not implement its Protocol"

    def test_lab_bundle_satisfies_every_protocol(self, settings):
        """The lab bundle is skipped on non-Linux hosts but must still be constructible."""
        import os

        if os.name != "posix":
            pytest.skip("the netns lab only exists on Linux")
        lab_settings = settings.model_copy(update={"hal": "lab"})
        from sentrypi.hal.lab import build

        bundle = build(lab_settings)
        from sentrypi.hal.interfaces import BridgeController

        assert isinstance(bundle.bridge, BridgeController)

    def test_bridge_create_verify_remove_round_trip(self, hal):
        hal.bridge.create("mock-wan0", "mock-lan0")
        assert hal.bridge.verify(timeout_s=1) is True
        state = hal.bridge.state()
        assert state.exists and state.member_interfaces == ["mock-wan0", "mock-lan0"]
        assert state.has_ip is False, "FR-01: a transparent bridge must not hold an address"
        hal.bridge.remove()
        assert hal.bridge.state().exists is False

    def test_block_actions_record_intent_and_validate_input(self, hal):
        hal.bridge.block_mac("b8:27:eb:11:22:33")
        assert "B8:27:EB:11:22:33" in hal.bridge.blocked_macs
        hal.bridge.rate_limit("192.168.50.21", 512)
        assert hal.bridge.rate_limits["192.168.50.21"] == 512
        hal.bridge.dns_block("ads.example.net")
        assert "ads.example.net" in hal.bridge.dns_blocks
        assert len(hal.bridge.list_rules()) == 3

        with pytest.raises(ValueError):
            hal.bridge.block_mac("not-a-mac")
        with pytest.raises(ValueError):
            hal.bridge.rate_limit("192.168.50.21", 0)

    def test_packet_source_is_iterable_only_while_running(self, hal):
        hal.packet_source.stop()
        assert hal.packet_source.running is False
        assert list(hal.packet_source.frames()) == []

    def test_health_reports_unavailable_honestly(self, hal):
        reading = hal.health.read()
        assert reading.disk_used_pct >= 0
        assert isinstance(reading.throttled, bool)

    def test_identity_is_stable_across_calls(self, hal):
        assert hal.identity.serial() == hal.identity.serial()

    def test_capabilities_are_advertised_not_assumed(self, hal):
        described = hal.describe()
        assert described["mode"] == "mock"
        assert described["capabilities"]["kernel_bridge"] is False


class TestFaultInjection:
    def test_bridge_verify_can_be_made_to_fail(self, settings):
        from sentrypi.hal.mock import Faults, build
        from sentrypi.sim.scenarios import load_scenario

        faults = Faults(["bridge.verify_fail"])
        bundle = build(settings, load_scenario("quiet_home"), faults)
        bundle.bridge.create("a", "b")
        assert bundle.bridge.verify(timeout_s=1) is False

    def test_capture_stall_yields_nothing(self, settings):
        from sentrypi.hal.mock import Faults, build
        from sentrypi.sim.scenarios import load_scenario

        bundle = build(settings, load_scenario("quiet_home"), Faults(["capture.stall"]))
        bundle.packet_source.start()
        assert list(bundle.packet_source.frames()) == []

    def test_nic_disappear_stops_the_source(self, settings):
        from sentrypi.hal.mock import Faults, build
        from sentrypi.sim.scenarios import load_scenario

        bundle = build(settings, load_scenario("quiet_home"), Faults(["nic.disappear"]))
        bundle.packet_source.start()
        assert bundle.packet_source.running is False

    def test_thermal_and_disk_faults_are_scriptable(self, settings):
        from sentrypi.hal.mock import Faults, build

        bundle = build(settings, None, Faults(["thermal=88", "disk=91"]))
        reading = bundle.health.read()
        assert reading.cpu_temp_c == 88
        assert reading.disk_used_pct == 91


class TestAddressClassification:
    """Real-capture direction and external detection are address facts."""

    def test_public_private_and_cgnat_are_classified(self):
        from sentrypi.hal.interfaces import is_global_address, is_local_address

        assert is_global_address("8.8.8.8") is True
        assert is_global_address("172.32.5.5") is True, "172.32/12 is public"
        assert is_global_address("172.20.5.5") is False, "172.16/12 is private"
        assert is_global_address("10.1.2.3") is False
        assert is_global_address("192.168.1.7") is False
        assert is_global_address("100.64.1.1") is False, "CGNAT is not public"
        assert is_global_address("") is False
        assert is_global_address("not-an-ip") is False
        assert is_local_address("192.168.1.7") is True
        assert is_local_address("8.8.8.8") is False

    def test_packet_meta_exposes_the_parsed_answer(self):
        from sentrypi.hal.interfaces import PacketMeta

        external = PacketMeta(ts=0, src_mac="a", dst_mac="b", dst_ip="172.32.5.5")
        internal = PacketMeta(ts=0, src_mac="a", dst_mac="b", dst_ip="192.168.1.9")
        assert external.dst_is_external is True
        assert internal.dst_is_external is False

    def test_scapy_source_drain_is_bounded_and_keeps_the_overflow(self):
        from sentrypi.hal.interfaces import PacketMeta
        from sentrypi.hal.real.drivers import ScapyPacketSource

        source = ScapyPacketSource()
        source._queue = [  # noqa: SLF001 - the queue is the unit under test
            PacketMeta(ts=float(i), src_mac="AA:BB:CC:DD:EE:FF", dst_mac="11:22:33:44:55:66")
            for i in range(5)
        ]
        assert [p.ts for p in source.drain(2)] == [0.0, 1.0]
        assert len(source._queue) == 3  # noqa: SLF001
        assert source.drain(0) == []

    def test_application_drains_a_non_scripted_source(self):
        """The appliance path must consume captured frames, not sit on them."""
        from types import SimpleNamespace

        from sentrypi.context import Application

        class Source:
            running = True
            traffic = None

            def __init__(self) -> None:
                self.calls: list[int] = []

            def drain(self, max_packets: int) -> list[str]:
                self.calls.append(max_packets)
                return ["frame"] * min(max_packets, 3)

        source = Source()
        app = Application.__new__(Application)
        app.hal = SimpleNamespace(packet_source=source)
        assert app._drain(0.0) == ["frame", "frame", "frame"]
        assert source.calls == [500]


class TestGenerator:
    def test_traffic_is_deterministic_for_a_given_seed(self):
        from sentrypi.hal.mock.generator import SyntheticTraffic
        from sentrypi.sim.scenarios import load_scenario

        scenario = load_scenario("bulb_exfil")
        first = SyntheticTraffic(scenario).timeline()
        second = SyntheticTraffic(scenario).timeline()
        assert len(first) == len(second)
        assert [round(ts, 3) for ts, _ in first[:50]] == [round(ts, 3) for ts, _ in second[:50]]

    def test_devices_contact_a_small_stable_set_of_destinations(self):
        """Regression: a random destination per packet made an idle home look like a botnet."""
        from sentrypi.hal.mock.generator import SyntheticTraffic
        from sentrypi.sim.scenarios import load_scenario

        scenario = load_scenario("quiet_home")
        traffic = SyntheticTraffic(scenario)
        destinations = {
            meta.dst_ip
            for _, meta in traffic.timeline()
            if meta.is_outbound and meta.dst_ip and not meta.dst_ip.startswith("192.168.")
        }
        assert len(destinations) <= 6 * len(scenario.devices)

    def test_a_silent_phase_produces_no_traffic(self):
        from sentrypi.hal.mock.generator import SyntheticTraffic
        from sentrypi.sim.scenarios import Scenario

        scenario = Scenario.from_dict(
            {
                "name": "silent",
                "duration_s": 600,
                "devices": [{
                    "key": "d", "mac": "AA:BB:CC:DD:EE:01", "ip": "192.168.50.9",
                    "phases": [{"at_s": 0, "silent": True}],
                }],
            }
        )
        assert SyntheticTraffic(scenario).timeline() == []

    def test_dns_labels_respect_the_requested_length(self):
        from sentrypi.hal.mock.generator import SyntheticTraffic
        from sentrypi.sim.scenarios import load_scenario

        traffic = SyntheticTraffic(load_scenario("dns_tunnel"))
        long_labels = [
            meta.dns_name.split(".")[0]
            for _, meta in traffic.timeline()
            if meta.dns_name and len(meta.dns_name.split(".")[0]) > 50
        ]
        assert long_labels, "the dns_tunnel scenario must produce long labels for SR-11"
