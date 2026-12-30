"""D-04 — the privileged helper protocol (``deploy/sentrypi_helper.py``).

The privilege model only holds if the two halves agree, so these tests exercise the
real ``handle()`` entry point the socket server uses — framing, allow-list,
re-validation, size limits — plus a live-socket round trip with the real
``PrivilegedHelperClient`` on platforms that have AF_UNIX (the appliance, i.e.
Linux). This Windows test host has no AF_UNIX at all, hence the gate.
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

from sentrypi.hal.errors import HalError
from sentrypi.hal.real.drivers import PrivilegedHelperClient

HELPER = Path(__file__).resolve().parents[2] / "deploy" / "sentrypi_helper.py"
HAS_AF_UNIX = hasattr(socket, "AF_UNIX")


def _load_helper_module():
    spec = importlib.util.spec_from_file_location("sentrypi_helper", HELPER)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="session")
def helper_mod():
    return _load_helper_module()


@pytest.fixture
def verbs(helper_mod, tmp_path):
    """The production dispatch table, dry-run, writing the conf into tmp_path."""
    runner = helper_mod.Runner(dry_run=True)
    conf = tmp_path / "sentrypi-block.conf"
    return helper_mod.build_verbs(conf, runner), conf


@pytest.fixture
def call(helper_mod, verbs):
    """``handle()`` — everything ``serve()`` does with a received line, minus I/O."""
    table, _conf = verbs

    def _call(payload: bytes) -> dict:
        return helper_mod.handle(payload, table)

    return _call


@pytest.fixture
def dns_conf(verbs):
    _table, conf = verbs
    return conf


class TestContractParity:
    def test_the_helper_and_the_client_agree_on_the_verb_set(self, helper_mod, verbs):
        table, _conf = verbs
        assert set(table) == set(PrivilegedHelperClient.ALLOWED_VERBS), (
            "server verbs and client allow-list must move together"
        )

    def test_the_helper_is_stdlib_only(self):
        source = HELPER.read_text(encoding="utf-8")
        for name in ("flask", "yaml", "pydantic", "requests", "bcrypt", "jwt", "pyotp"):
            assert f"import {name}" not in source, f"{name} must not be needed by root"

    def test_the_helper_never_builds_a_shell_command(self):
        source = HELPER.read_text(encoding="utf-8")
        assert "shell=True" not in source
        assert "os.system" not in source


class TestDispatch:
    def test_a_happy_path_round_trip(self, call):
        response = call(
            json.dumps(
                {"verb": "bridge.create",
                 "params": {"bridge": "br0", "wan": "eth0", "lan": "eth1"}}
            ).encode() + b"\n"
        )
        assert response["ok"] is True
        assert response["result"]["members"] == ["eth0", "eth1"]
        assert response["result"]["has_ip"] is False, "FR-01: a transparent bridge holds no IP"

    def test_malformed_json_is_refused(self, call):
        response = call(b"this is not json\n")
        assert response["ok"] is False and "malformed" in response["error"]

    def test_a_verb_outside_the_allow_list_never_reaches_a_command(self, call):
        response = call(json.dumps({"verb": "rm.rf", "params": {"path": "/"}}).encode() + b"\n")
        assert response["ok"] is False and "not allowed" in response["error"]

    def test_an_oversized_request_is_refused(self, call):
        response = call(b"x" * (70 * 1024) + b"\n")
        assert response["ok"] is False and "too large" in response["error"]

    @pytest.mark.parametrize(
        "verb,params",
        [
            ("nft.block_mac", {"mac": "not-a-mac"}),
            ("nft.block_ip", {"ip": "999.1.1.1"}),
            ("nft.rate_limit", {"ip": "192.168.50.5", "kbps": 0}),
            ("dns.block", {"domain": "evil.example.net; reboot"}),
            ("dns.block", {"domain": "a/../../etc/passwd"}),
            ("bridge.create", {"bridge": "br0; reboot", "wan": "eth0", "lan": "eth1"}),
        ],
    )
    def test_values_are_revalidated_server_side(self, call, verb, params):
        """The client validates too — the root side must never trust that it did."""
        response = call(json.dumps({"verb": verb, "params": params}).encode() + b"\n")
        assert response["ok"] is False, response

    def test_valid_values_are_accepted(self, call):
        for verb, params in [
            ("nft.block_mac", {"mac": "84:0d:8e:aa:bb:cc"}),
            ("nft.unblock_ip", {"ip": "192.168.50.99"}),
            ("nft.rate_limit", {"ip": "192.168.50.5", "kbps": 512}),
        ]:
            response = call(json.dumps({"verb": verb, "params": params}).encode() + b"\n")
            assert response["ok"] is True, response

    def test_dns_blocks_land_in_the_dnsmasq_conf_and_can_be_removed(self, call, dns_conf):
        def dns(action: str, domain: str) -> dict:
            return call(
                json.dumps({"verb": action, "params": {"domain": domain}}).encode() + b"\n"
            )

        assert dns("dns.block", "evil.example.net")["ok"] is True
        assert "address=/evil.example.net/#" in dns_conf.read_text(encoding="utf-8")

        # Idempotent: blocking twice does not duplicate the line.
        dns("dns.block", "evil.example.net")
        assert dns_conf.read_text(encoding="utf-8").count("evil.example.net") == 1

        dns("dns.unblock", "evil.example.net")
        assert "evil.example.net" not in dns_conf.read_text(encoding="utf-8")

    def test_reload_is_tolerated_when_dnsmasq_is_absent(self, call):
        response = call(b'{"verb": "dnsmasq.reload", "params": {}}\n')
        assert response["ok"] is True, response

    def test_ap_verbs_fail_with_the_documented_reason(self, call):
        response = call(b'{"verb": "ap.start", "params": {}}\n')
        assert response["ok"] is False
        assert "AP mode is not implemented" in response["error"]


# ---------------------------------------------------------------------------
# live socket — the exact path the appliance uses (Linux only on this host)
# ---------------------------------------------------------------------------
@pytest.fixture
def live_helper():
    if not HAS_AF_UNIX:
        pytest.skip("this platform has no AF_UNIX sockets")
    work = Path(tempfile.mkdtemp(prefix="spih"))
    sock = work / "h.sock"
    proc = subprocess.Popen(
        [sys.executable, str(HELPER), "--socket", str(sock),
         "--dry-run", "--dnsmasq-conf", str(work / "sentrypi-block.conf")],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    deadline = time.time() + 10.0
    while time.time() < deadline and not sock.exists():
        if proc.poll() is not None:
            shutil.rmtree(work, ignore_errors=True)
            raise AssertionError("helper exited before creating its socket")
        time.sleep(0.05)
    try:
        yield PrivilegedHelperClient(socket_path=str(sock)), sock, work
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        shutil.rmtree(work, ignore_errors=True)


class TestLiveSocket:
    def test_the_real_client_round_trips(self, live_helper):
        client, _sock, _work = live_helper
        result = client.call("bridge.create", bridge="br0", wan="eth0", lan="eth1")
        assert result["members"] == ["eth0", "eth1"]

    def test_the_client_raises_on_a_refused_request(self, live_helper):
        client, _sock, _work = live_helper
        with pytest.raises(HalError, match="AP mode is not implemented"):
            client.call("ap.start")

    @pytest.mark.skipif(os.name != "posix", reason="SO_PEERCRED is Linux-only")
    def test_peer_uid_pins_the_client(self):
        work = Path(tempfile.mkdtemp(prefix="spih"))
        sock = work / "h.sock"
        mismatched = "0" if os.getuid() != 0 else "1"
        proc = subprocess.Popen(
            [sys.executable, str(HELPER), "--socket", str(sock), "--dry-run",
             "--dnsmasq-conf", str(work / "c.conf"), "--peer-uid", mismatched],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            deadline = time.time() + 10.0
            while time.time() < deadline and not sock.exists():
                time.sleep(0.05)
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
                conn.settimeout(5.0)
                conn.connect(str(sock))
                # SO_PEERCRED is checked immediately on accept, before the server
                # reads a request. A rejected peer may receive the error and have
                # the socket closed before sendall() runs, causing a spurious
                # BrokenPipeError on faster Python/Linux runners.
                buf = b""
                while not buf.endswith(b"\n"):
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    buf += chunk
            response = json.loads(buf.decode())
            assert response["ok"] is False and "permission" in response["error"]
        finally:
            proc.terminate()
            proc.wait(timeout=5)
            shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# Stage 16D: the root side checks protected targets and tells what is in force
# ---------------------------------------------------------------------------
class Kernel:
    """Answers ``ip`` and ``nft`` like a machine with one bridge port, a gateway and one block."""

    dry_run = False
    ADDR = [{"link_type": "loopback", "address": "00:00:00:00:00:00", "addr_info": [{"local": "127.0.0.1"}]},
            {"link_type": "ether", "address": "b8:27:eb:00:00:01", "addr_info": [{"local": "192.168.50.2"}]}]
    ANSWERS = {
        "addr": ADDR, "route": [{"dst": "default", "gateway": "192.168.50.1"}],
        "neigh": [{"dst": "192.168.50.1", "lladdr": "10:00:00:00:00:01"}, {"dst": "192.168.50.7"}],
        "ruleset": {"nftables": [
            {"set": {"family": "bridge", "table": "sentrypi_pre", "name": "blocked_ips", "elem": ["192.168.50.8"]}},
            {"set": {"family": "inet", "table": "other", "name": "blocked_ips", "elem": ["192.168.50.9"]}}]},
    }

    def __init__(self, broken=""):
        self.broken, self.commands = broken, []

    def run(self, *argv):
        self.commands.append(argv)
        if self.broken and self.broken in argv:
            raise self.error(f"{argv[0]} failed")
        return json.dumps(next((self.ANSWERS[word] for word in argv if word in self.ANSWERS), {}))


@pytest.fixture
def kernel(helper_mod, tmp_path, monkeypatch):
    monkeypatch.setenv("SENTRYPI_PROTECTED_TARGETS", "192.168.50.20, AA-BB-CC-00-00-20")

    def build(broken=""):
        run = Kernel(broken)
        run.error = helper_mod.HelperError
        table = helper_mod.build_verbs(tmp_path / "block.conf", run)
        return run, lambda verb, **params: helper_mod.handle(
            json.dumps({"verb": verb, "params": params}).encode(), table)

    return build


class TestProtectedTargetsInTheHelper:
    @pytest.mark.parametrize(("verb", "params", "why"), [
        ("nft.block_mac", {"mac": "B8:27:EB:00:00:01"}, "this SentryPi"),
        ("nft.block_ip", {"ip": "192.168.50.2"}, "this SentryPi"),
        ("nft.block_ip", {"ip": "192.168.50.1"}, "the gateway"),
        ("nft.block_mac", {"mac": "10:00:00:00:00:01"}, "the gateway"),
        ("nft.rate_limit", {"ip": "192.168.50.1", "kbps": 512}, "the gateway"),
        ("nft.block_ip", {"ip": "192.168.50.20"}, "protected list"),
        ("nft.block_mac", {"mac": "aa:bb:cc:00:00:20"}, "protected list"),
        ("nft.block_mac", {"mac": "ff:ff:ff:ff:ff:ff"}, "broadcast"),
        ("nft.block_ip", {"ip": "127.0.0.1"}, "loopback"),
        ("nft.block_ip", {"ip": "239.1.1.1"}, "multicast"),
        ("nft.block_ip", {"ip": "fe80::1"}, "only IPv4"),
        ("nft.rate_limit", {"ip": "192.168.50.8", "kbps": 256}, "only limits to 512"),
    ])
    def test_it_is_refused_whatever_the_application_says(self, kernel, verb, params, why):
        run, call = kernel()
        answer = call(verb, **params)
        assert answer["ok"] is False and why in answer["error"]
        assert not any("element" in command for command in run.commands)

    def test_another_device_is_blocked_in_the_bridge_table(self, kernel):
        run, call = kernel()
        assert call("nft.block_ip", ip="192.168.50.8")["ok"]
        assert run.commands[-1][:6] == ("nft", "add", "element", "bridge", "sentrypi_pre", "blocked_ips")

    @pytest.mark.parametrize("broken", ["addr", "route", "neigh"])
    def test_a_check_that_cannot_be_made_is_a_refusal(self, kernel, broken):
        run, call = kernel(broken)
        assert call("nft.block_ip", ip="192.168.50.8")["ok"] is False
        assert not any("element" in command for command in run.commands)

    def test_undoing_is_never_refused(self, kernel):
        _run, call = kernel()
        assert call("nft.unblock_ip", ip="192.168.50.1")["ok"]

    def test_undoing_what_is_already_gone_succeeds(self, kernel):
        _run, call = kernel("delete")
        assert call("nft.unblock_ip", ip="192.168.50.77")["result"]["absent"] is True
        assert call("nft.unblock_ip", ip="192.168.50.8")["ok"] is False, "it is still in the set"


class TestReadBackInTheHelper:
    def test_the_sets_and_the_blocked_websites_are_listed(self, kernel):
        _run, call = kernel()
        call("dns.block", domain="ads.example.net")
        listed = call("nft.list")["result"]
        assert listed["sets"] == {"blocked_ips": ["192.168.50.8"]} and listed["domains"] == ["ads.example.net"]

    def test_rules_that_cannot_be_read_are_not_an_empty_list(self, kernel):
        _run, call = kernel("ruleset")
        assert call("nft.list")["ok"] is False
