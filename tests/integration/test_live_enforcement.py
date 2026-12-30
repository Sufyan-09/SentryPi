"""Blocks on a real kernel bridge: ``unshare -n python -m pytest -m lab`` as root.

Two network namespaces talk through a bridge in the namespace of this test, the way two sides
of a home talk through an inline SentryPi. The shipped ruleset is loaded by the shipped helper
and driven by the shipped driver; only the socket between them is left out. Needs Linux, root,
iproute2, nftables and ping, and must be run in a network namespace of its own.
"""

from __future__ import annotations

import importlib.util
import json
import subprocess
import time
from contextlib import ExitStack
from pathlib import Path

import pytest

from sentrypi.hal.errors import HalError
from sentrypi.hal.real.drivers import KernelBridge

pytestmark = pytest.mark.lab
ROOT = Path(__file__).resolve().parents[2]
RULESET = str(ROOT / "deploy/nftables/sentrypi.nft")
NAMES, NET = ("sp-a", "sp-b"), "10.99.0"
BRIDGE = "sptestbr"


def run(*argv, check=True):
    return subprocess.run(argv, check=check, capture_output=True, text=True).stdout


class InProcessHelper:
    """The helper's own dispatch, without the socket."""

    def __init__(self, conf):
        spec = importlib.util.spec_from_file_location("sentrypi_helper_lab", ROOT / "deploy/sentrypi_helper.py")
        self.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.module)
        self.verbs = self.module.build_verbs(conf, self.module.Runner())

    def call(self, verb, **params):
        answer = self.module.handle(json.dumps({"verb": verb, "params": params}).encode(), self.verbs)
        if not answer["ok"]:
            raise HalError(answer["error"], operation=verb)
        return answer["result"]


@pytest.fixture
def home(tmp_path):
    with ExitStack() as stack:
        stack.callback(run, "nft", "delete", "table", "bridge", "sentrypi_pre", check=False)
        stack.callback(run, "nft", "delete", "table", "inet", "sentrypi_fw", check=False)
        run("ip", "link", "add", BRIDGE, "type", "bridge")
        stack.callback(run, "ip", "link", "del", BRIDGE, check=False)
        for number, name in enumerate(NAMES, start=1):
            run("ip", "netns", "add", name)
            stack.callback(run, "ip", "netns", "del", name, check=False)
            run("ip", "link", "add", f"v{name}", "type", "veth", "peer", "name", "eth0", "netns", name)
            run("ip", "-n", name, "addr", "add", f"{NET}.{number}/24", "dev", "eth0")
            run("ip", "-n", name, "link", "set", "eth0", "address", f"02:00:00:00:00:0{number}", "up")
            run("ip", "link", "set", f"v{name}", "master", BRIDGE, "up")
        run("ip", "link", "set", BRIDGE, "up")
        switch = Path("/proc/sys/net/bridge/bridge-nf-call-iptables")
        if switch.exists():  # br_netfilter is loaded here; a Raspberry Pi has no reason to load it
            switch.write_text("0", encoding="ascii")
        bridge = KernelBridge({"bridge_if": BRIDGE}, InProcessHelper(tmp_path / "block.conf"))
        bridge.load_ruleset(RULESET)
        deadline = time.monotonic() + 10
        while not reaches() and time.monotonic() < deadline:
            time.sleep(0.2)
        assert reaches(), "the two sides must reach each other before anything is blocked"
        yield bridge


def reaches():
    return subprocess.run(
        ["ip", "netns", "exec", NAMES[0], "ping", "-c2", "-i0.2", "-W1", f"{NET}.2"],
        capture_output=True, check=False).returncode == 0


@pytest.mark.parametrize(("block", "unblock", "target"), [
    ("block_ip", "unblock_ip", f"{NET}.1"), ("block_mac", "unblock_mac", "02:00:00:00:00:01")])
def test_a_block_stops_the_traffic_and_undoing_it_lets_it_pass(home, block, unblock, target):
    getattr(home, block)(target)
    assert home.active_blocks() == {(block, target)}
    assert not reaches()
    home.load_ruleset(RULESET)
    assert not reaches(), "loading the ruleset again keeps what the owner blocked"
    getattr(home, unblock)(target)
    assert home.active_blocks() == set() and reaches()
    getattr(home, unblock)(target)  # already gone


def test_loading_the_ruleset_again_does_not_double_it(home):
    before = len(home.list_rules())
    home.load_ruleset(RULESET)
    home.load_ruleset(RULESET)
    assert len(home.list_rules()) == before


def test_a_slowed_down_device_stays_connected_and_is_slow(home):
    home.rate_limit(f"{NET}.1", KernelBridge.RATE)
    assert reaches()
    sink = subprocess.Popen(
        ["ip", "netns", "exec", NAMES[1], "python3", "-c",
         "import socket,time\ns=socket.create_server(('',5001))\nc,_=s.accept()\nt=time.time();n=0\n"
         "while time.time()-t<3:n+=len(c.recv(65536))\nprint(n//3000)"], stdout=subprocess.PIPE, text=True)
    time.sleep(0.5)
    subprocess.run(
        ["ip", "netns", "exec", NAMES[0], "timeout", "5", "python3", "-c",
         f"import socket\ns=socket.create_connection(('{NET}.2',5001))\nwhile 1:s.sendall(b'x'*65536)"],
        capture_output=True, check=False)
    rate = int(sink.communicate(timeout=10)[0])
    assert 100 < rate < 1500, f"{rate} kbytes/second; without the limit this link does gigabytes"


def test_this_machine_is_refused_by_the_helper(home):
    run("ip", "addr", "add", f"{NET}.9/24", "dev", BRIDGE)
    with pytest.raises(HalError, match="this SentryPi"):
        home.block_ip(f"{NET}.9")
    assert home.active_blocks() == set()
