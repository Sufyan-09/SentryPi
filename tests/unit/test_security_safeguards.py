"""What the scanner may reach and what may never be blocked: the parts below the API."""

from __future__ import annotations

import subprocess
import sys
import types
from types import SimpleNamespace as NS

import pytest

from sentrypi.core.models import Device, DeviceClass, TrustState
from sentrypi.hal.errors import HalCancelled, HalError, HalTimeout
from sentrypi.hal.real import drivers
from sentrypi.hal.real.drivers import NmapScanner, PiIdentity
from sentrypi.services.nmap import NmapAdapter, PortScanRefused, PortScanRuns
from sentrypi.services.remediation.safeguards import TargetGuard
from sentrypi.settings import Settings

GATEWAY_IP, GATEWAY, ATTACKER = "192.168.1.1", "AA:00:00:00:00:01", "AA:00:00:00:00:66"


class TestSettings:
    @pytest.mark.parametrize("value", ["", "10.10.10.0/24", " 10.0.0.0/8 , fd00::/64 ", "192.168.1.7"])
    def test_scan_networks(self, value):
        assert Settings(_env_file=None, scan_networks=value).scan_networks == value

    @pytest.mark.parametrize("value", ["0.0.0.0/0", "8.8.8.0/24", "172.16.0.0/11", "::/0", "10.0.0.1/8", "lan"])
    def test_scan_networks_can_only_narrow(self, value):
        with pytest.raises(ValueError):
            Settings(_env_file=None, scan_networks=value)

    def test_protected_targets(self):
        assert Settings(_env_file=None, protected_targets="10.10.10.1, aa-bb-cc-dd-ee-ff").protected_targets
        for wrong in ("router", "10.10.10.0/24", "aa:bb"):
            with pytest.raises(ValueError):
                Settings(_env_file=None, protected_targets=wrong)


class TestTargetGuard:
    def _add(self, repos, mac, ip, first_seen, **fields):
        repos.devices.ensure(mac, ip=ip, ts=first_seen, **fields)

    def test_a_device_posing_as_the_gateway_can_still_be_blocked(self, repos):
        self._add(repos, GATEWAY, GATEWAY_IP, 100.0)
        self._add(repos, ATTACKER, GATEWAY_IP, 200.0)  # ARP spoofing: the same address, later
        guard = TargetGuard(repos.devices, gateways=lambda: {GATEWAY_IP})
        assert guard("block_mac", ATTACKER) is None
        assert "gateway" in guard("block_mac", GATEWAY) and "gateway" in guard("block_ip", GATEWAY_IP)

    @pytest.mark.parametrize(("source", "protected"), [
        ("gateway", True), (None, True), ("hostname", False), ("service", False), ("dhcp", False),
    ])
    def test_calling_itself_a_router_does_not_protect_a_device(self, repos, source, protected):
        self._add(repos, ATTACKER, "192.168.1.66", 100.0, device_class=DeviceClass.ROUTER)
        device = repos.devices.get_by_mac(ATTACKER)
        if source:
            repos.devices.set_class(device.device_id, DeviceClass.ROUTER, source=source, reason="test")
        assert (TargetGuard(repos.devices)("block_mac", ATTACKER) is not None) is protected

    def test_the_first_router_is_the_gateway(self, repos):
        for mac, ip, seen in ((GATEWAY, GATEWAY_IP, 100.0), (ATTACKER, "192.168.1.66", 200.0)):
            self._add(repos, mac, ip, seen)
            repos.devices.set_class(repos.devices.get_by_mac(mac).device_id, DeviceClass.ROUTER,
                                    source="gateway", reason="carries traffic")
        guard = TargetGuard(repos.devices)
        assert guard("block_mac", GATEWAY) and guard("block_mac", ATTACKER) is None


class TestIdentity:
    def test_the_default_gateway(self, tmp_path):
        packed = f"{int.from_bytes(bytes([10, 10, 10, 1]), sys.byteorder):08X}"
        routes = tmp_path / "route"
        routes.write_text(
            "Iface\tDestination\tGateway\tFlags\n"
            f"eth0\t00000000\t{packed}\t0003\n"
            f"eth0\t000A0A0A\t00000000\t0001\n"
            "tun0\t00000000\t00000000\t0001\n", encoding="ascii")
        assert PiIdentity({}).gateway_ips(routes) == {"10.10.10.1"}
        assert PiIdentity({}).gateway_ips(tmp_path / "none") == set()

    def test_the_own_addresses(self, tmp_path):
        trie = tmp_path / "fib_trie"
        trie.write_text(
            "Main:\n  +-- 0.0.0.0/0 3 0 5\n     |-- 10.10.10.0\n        /24 link UNICAST\n"
            "     |-- 10.10.10.50\n        /32 host LOCAL\n     |-- 10.10.10.255\n        /32 link BROADCAST\n",
            encoding="ascii")
        assert PiIdentity({}).own_ips(trie) == {"10.10.10.50"}
        assert PiIdentity({}).own_ips(tmp_path / "none") == set()


PROGRAM = """
import pathlib, signal, sys, time
how, mark = sys.argv[1], pathlib.Path(sys.argv[2])
if how == "deaf":
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
mark.write_text("runs")
if how in ("slow", "deaf"):
    time.sleep(60)
if how == "refuses":
    sys.stderr.write("requires root privileges")
print("<nmaprun/>")
"""


class TestNmapDriver:
    """The real driver over a stand-in for python-nmap. Nmap itself is a harmless program of the test."""

    IP = "192.168.1.50"

    @pytest.fixture
    def nmap(self, monkeypatch, tmp_path):
        """``nmap(hosts, how)``: what the answer holds, and how the program behaves."""
        module = types.ModuleType("nmap")
        script, mark, started, state = tmp_path / "nmap.py", tmp_path / "mark", [], NS(hosts={}, how="quick")
        script.write_text(PROGRAM)

        class Host(dict):
            def state(self):
                return "up"

            def all_protocols(self):
                return list(self)

        class PortScanner:
            _nmap_path = "nmap"

            def analyse_nmap_xml_scan(self, output, said, errors, warnings):
                if errors:
                    raise RuntimeError("".join(errors))

            def all_hosts(self):
                return list(state.hosts)

            def __getitem__(self, ip):
                return Host(state.hosts[ip])

        real = subprocess.Popen

        def popen(command, **how):
            process = real([sys.executable, str(script), state.how, str(mark)], **how)
            process.asked = command
            started.append(process)
            return process

        module.PortScanner = PortScanner
        monkeypatch.setitem(sys.modules, "nmap", module)
        monkeypatch.setattr(drivers.subprocess, "Popen", popen)
        monkeypatch.setattr(NmapScanner, "ASK_EVERY_S", 0.05)

        def prepare(hosts=None, how="quick"):
            state.hosts, state.how = hosts or {}, how
            return NS(started=started, mark=mark, script=script, real=real)
        yield prepare
        for process in started:
            if process.poll() is None:
                process.kill()
                process.communicate()

    def test_what_is_asked_of_nmap(self, nmap):
        fake = nmap({self.IP: {"tcp": {80: {"state": "open", "name": "http"}}}})
        assert NmapScanner().syn_scan(self.IP, [80])["services"][0]["port"] == 80
        command = fake.started[0].asked
        assert command[:6] == ["nmap", "-oX", "-", self.IP, "-p", "80"]
        assert command[-4:] == ["-sV", "-T4", "--host-timeout", "60s"]
        assert not {"-O", "-A", "--script", "-sU", "-T5"} & set(command)

    def test_the_process_has_a_deadline(self, nmap, monkeypatch):
        nmap()
        seen = []
        monkeypatch.setattr(NmapScanner, "_run", lambda self, command, ip, deadline: seen.append(deadline) or ("", ""))
        NmapScanner().syn_scan(self.IP, [80])
        assert seen == [90]

    def test_a_process_that_overran_is_a_timeout_and_is_ended(self, nmap):
        fake = nmap(how="slow")
        with pytest.raises(HalTimeout):
            NmapScanner()._run(["nmap"], self.IP, 0.3)
        assert fake.started[0].poll() is not None

    def test_any_other_failure_is_a_hal_error(self, nmap):
        nmap(how="refuses")
        with pytest.raises(HalError, match="requires root"):
            NmapScanner().syn_scan(self.IP, [80])

    def test_a_host_nmap_gave_up_on_is_not_one_without_open_ports(self, nmap, monkeypatch):
        nmap({self.IP: {}})
        assert NmapScanner().syn_scan(self.IP, [80])["services"] == []
        monkeypatch.setattr(NmapScanner, "HOST_TIMEOUT_S", 0)
        with pytest.raises(HalTimeout, match="gave up"):
            NmapScanner().syn_scan(self.IP, [80])

    # On Windows a program cannot refuse to end.
    @pytest.mark.parametrize("how", ["slow"] if sys.platform == "win32" else ["slow", "deaf"])
    def test_it_is_ended_when_the_permission_ends_and_nothing_else_is(self, nmap, monkeypatch, tmp_path, how):
        fake = nmap(how=how)
        monkeypatch.setattr(NmapScanner, "END_S", 0.3)
        other = fake.real([sys.executable, str(fake.script), "slow", str(tmp_path / "other")])
        try:
            scanner = NmapScanner()
            scanner.stop_when = lambda ip: "consent was withdrawn" if fake.mark.exists() else None
            with pytest.raises(HalCancelled, match="consent was withdrawn"):
                scanner.syn_scan(self.IP, [80])
            assert fake.started[0].poll() is not None, "Nmap has ended"
            assert other.poll() is None, "another program goes on"
        finally:
            other.kill()
            other.wait()

    def test_a_scan_that_is_not_allowed_starts_nothing(self, nmap):
        fake = nmap()
        scanner = NmapScanner()
        scanner.stop_when = lambda ip: "no"
        with pytest.raises(HalCancelled):
            scanner.syn_scan(self.IP, [80])
        assert fake.started == []


class TestPortScanConfirmation:
    def _runs(self, **kwargs):
        device = Device(device_id="dev-nas", mac="AA:BB:CC:00:00:01", ip="192.168.1.40",
                        device_class=DeviceClass.NAS, trust=TrustState.VERIFIED)
        devices = types.SimpleNamespace(list=lambda limit=0: [device])
        calls: list[str] = []

        def scan(ip, _ports):
            calls.append(ip)
            return {"state": "up", "ports": []}

        return PortScanRuns(NmapAdapter(devices, scanner=scan), **kwargs), device, calls

    @pytest.mark.parametrize("check", ["ready", "authorize"])
    def test_the_target_is_judged_again_when_confirmed(self, check):
        reasons: list[str] = []
        runs, device, calls = self._runs(**{check: lambda *_args: reasons[-1] if reasons else None})
        request = runs.request(device, None, actor="admin")
        reasons.append("its address changed")
        with pytest.raises(PortScanRefused, match="address changed"):
            runs.confirm(request["scan_id"], request["confirm_token"], actor="admin")
        reasons.clear()
        with pytest.raises(PortScanRefused):  # the token is spent
            runs.confirm(request["scan_id"], request["confirm_token"], actor="admin")
        assert calls == [] and runs.get(request["scan_id"])["status"] == "refused"

    def test_a_token_that_is_not_ascii_is_refused(self):
        runs, device, _calls = self._runs()
        request = runs.request(device, None, actor="admin")
        with pytest.raises(PortScanRefused):
            runs.confirm(request["scan_id"], "é", actor="admin")
