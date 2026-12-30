"""Stage 16D: a block is reported as done only when it is in the active rules."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

from sentrypi.hal.errors import HalError, HalTimeout, HalUnavailable
from sentrypi.hal.mock import Faults, build
from sentrypi.hal.passive import NoBridge
from sentrypi.hal.real.drivers import KernelBridge, NmapScanner
from sentrypi.services.bridge.manager import BridgeManager
from sentrypi.services.remediation.service import (
    ConfirmationRequired,
    RemediationError,
    RemediationService,
)
from sentrypi.sim.scenarios import load_scenario

NOW = 1_700_000_000.0
MAC, IP = "84:0D:8E:AA:BB:CC", "192.168.50.41"
ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def bridge(settings):
    return build(settings, load_scenario("quiet_home"), Faults()).bridge


@pytest.fixture
def svc(settings, repos, bridge):
    bundle = build(settings, load_scenario("quiet_home"), Faults())
    return RemediationService(
        bridge=BridgeManager(bridge, bundle.watchdog), pending=repos.pending, audit=repos.remediation,
        devices=repos.devices,
    )


def ask(svc, action="block_mac", target=MAC, **kwargs):
    return svc.request(action=action, target=target, actor="admin", now=NOW, **kwargs)


def do(svc, action="block_mac", target=MAC, **kwargs):
    record = ask(svc, action, target, **kwargs)
    return record.action_id, svc.confirm(record.action_id, record.confirm_token, actor="admin", now=NOW)


def state(svc, action_id):
    return svc.pending.get(action_id).status


def audited(svc, action_id):
    return [row["status"] for row in svc.audit.for_action(action_id)]


def raising(error):
    def call(*_args, **_kwargs):
        raise error
    return call


class TestReadBack:
    @pytest.mark.parametrize(("action", "target"), [
        ("block_mac", MAC), ("block_ip", IP), ("rate_limit", IP), ("dns_block", "ads.example.net")])
    def test_what_is_in_the_rules_is_a_success(self, svc, action, target):
        action_id, result = do(svc, action, target)
        assert result["ok"] and state(svc, action_id) == "executed"
        assert svc.rollback(action_id, actor="admin", now=NOW)["ok"] and state(svc, action_id) == "rolled_back"

    def test_an_accepted_block_that_is_not_there_is_a_failure(self, svc, bridge, monkeypatch):
        monkeypatch.setattr(bridge, "block_mac", lambda _mac: None)
        action_id, result = do(svc)
        assert not result["ok"] and "not in the active rules" in result["error"]
        assert audited(svc, action_id) == ["requested", "failed"]

    def test_rules_that_cannot_be_read_leave_it_uncertain_and_undoable(self, svc, bridge, monkeypatch):
        with monkeypatch.context() as broken:
            broken.setattr(bridge, "active_blocks", raising(HalError("nft")))
            action_id, result = do(svc)
        assert not result["ok"] and result["status"] == "uncertain"
        assert audited(svc, action_id) == ["requested", "uncertain"]
        assert svc.rollback(action_id, actor="admin", now=NOW)["ok"] and bridge.blocked_macs == set()

    def test_a_timeout_is_settled_by_the_rules(self, svc, bridge, monkeypatch):
        def late(mac):
            bridge.blocked_macs.add(mac)
            raise HalTimeout("helper")

        monkeypatch.setattr(bridge, "block_mac", late)
        action_id, result = do(svc)
        assert result["ok"] and state(svc, action_id) == "executed"

    def test_a_timeout_without_an_answer_from_the_rules_is_uncertain(self, svc, bridge, monkeypatch):
        monkeypatch.setattr(bridge, "block_mac", raising(HalTimeout("helper")))
        monkeypatch.setattr(bridge, "active_blocks", raising(HalTimeout("helper")))
        action_id, result = do(svc)
        assert not result["ok"] and state(svc, action_id) == "uncertain"

    def test_an_undo_that_left_the_block_in_place_is_a_failure(self, svc, bridge, monkeypatch):
        action_id, _ = do(svc)
        monkeypatch.setattr(bridge, "unblock_mac", lambda _mac: None)
        assert not svc.rollback(action_id, actor="admin", now=NOW)["ok"]
        assert state(svc, action_id) == "executed" and audited(svc, action_id)[-1] == "rollback_failed"

    def test_unblocking_ends_every_action_that_claimed_the_block(self, svc):
        first, _ = do(svc)
        second, _ = do(svc)
        other, _ = do(svc, "block_ip", IP)
        _, result = do(svc, "unblock", MAC, params={"original_action": "block_mac"})
        assert result["ok"]
        assert [state(svc, a) for a in (first, second, other)] == ["rolled_back", "rolled_back", "executed"]
        assert svc.verify_audit()["ok"]


class TestAfterARestart:
    @pytest.mark.parametrize(("left", "in_rules", "expected"), [
        ("executing", True, "executed"), ("executing", False, "failed"), ("executing", None, "uncertain"),
        ("rolling_back", True, "executed"), ("rolling_back", False, "rolled_back"),
        ("rolling_back", None, "uncertain"),
        ("executed", True, "executed"), ("executed", False, "not_in_force"), ("executed", None, "executed"),
        ("uncertain", True, "executed"), ("uncertain", False, "not_in_force"), ("uncertain", None, "uncertain"),
    ])
    def test_every_open_action_is_compared_with_the_rules(self, svc, bridge, monkeypatch, left, in_rules, expected):
        record = ask(svc)
        svc.pending.set_status(record.action_id, left)
        if in_rules:
            bridge.blocked_macs.add(MAC)
        if in_rules is None:
            monkeypatch.setattr(bridge, "active_blocks", raising(HalUnavailable("no helper")))
        before = len(bridge.calls)
        changed = svc.reconcile(NOW + 60)
        assert state(svc, record.action_id) == expected
        assert changed == ([record.action_id] if expected != left else [])
        assert len(audited(svc, record.action_id)) == 1 + len(changed), "each correction is audited once"
        assert svc.reconcile(NOW + 61) == [] and len(bridge.calls) == before, "nothing is applied by itself"

    @pytest.mark.parametrize(("in_rules", "expected"), [(True, "failed"), (False, "executed")])
    def test_an_interrupted_unblock(self, svc, bridge, in_rules, expected):
        record = ask(svc, "unblock", MAC, params={"original_action": "block_mac"})
        svc.pending.set_status(record.action_id, "executing")
        if in_rules:
            bridge.blocked_macs.add(MAC)
        svc.reconcile(NOW)
        assert state(svc, record.action_id) == expected

    def test_a_request_nobody_confirmed_is_left_alone(self, svc):
        record = ask(svc)
        assert svc.reconcile(NOW) == [] and state(svc, record.action_id) == "pending"


class TestWithoutABackend:
    def test_a_block_without_an_effect_is_refused_but_undoing_is_not(self, svc, bridge):
        action_id, _ = do(svc)
        waiting = ask(svc, "block_ip", IP)
        svc.ready = lambda action, params: "the bridge is not active"
        with pytest.raises(RemediationError, match="not active"):
            ask(svc, "block_ip", IP)
        with pytest.raises(RemediationError, match="not active"):
            svc.confirm(waiting.action_id, waiting.confirm_token, actor="admin", now=NOW)
        assert state(svc, waiting.action_id) == "pending" and bridge.blocked_ips == set()
        assert svc.rollback(action_id, actor="admin", now=NOW)["ok"]

    def test_the_manager_says_what_a_block_would_do(self, bridge, monkeypatch):
        assert BridgeManager(bridge, None, simulated=True).enforcement()["state"] == "simulated"
        real = BridgeManager(bridge, None, wan_if=bridge.wan_if, lan_if=bridge.lan_if)
        assert real.enforcement()["state"] == "none"
        bridge.create("eth0", "eth1")
        assert real.enforcement() == {"state": "bridge", "reason": None}
        monkeypatch.setattr(bridge, "state", raising(HalUnavailable("no helper")))
        assert real.enforcement()["state"] == "none"
        assert BridgeManager(NoBridge(), None).enforcement()["state"] == "none"


class TestSessionBinding:
    def test_only_the_session_that_asked_can_confirm(self, svc, bridge):
        record = ask(svc, session="s-one")
        for session in ("s-two", ""):
            with pytest.raises(ConfirmationRequired, match="session"):
                svc.confirm(record.action_id, record.confirm_token, actor="admin", now=NOW, session=session)
        assert bridge.blocked_macs == set()
        assert svc.confirm(record.action_id, record.confirm_token, actor="admin", now=NOW, session="s-one")["ok"]

    def test_the_token_is_not_kept(self, svc):
        record = ask(svc, session="s-one")
        kept = svc.pending.get(record.action_id).confirm_token
        assert kept != record.confirm_token and len(kept) == 64


class Helper:
    """Answers like the root helper."""

    def __init__(self, **answers):
        self.answers, self.calls = answers, []

    def call(self, verb, **params):
        self.calls.append((verb, params))
        return self.answers.get(verb.replace(".", "_"), {})


class TestRealDriver:
    def test_the_active_blocks_come_from_the_kernel_and_the_resolver(self):
        listed = {"sets": {"blocked_macs": [MAC.lower()], "blocked_ips": [IP], "rate_limited_ips": ["192.168.50.9"]},
                  "domains": ["ads.example.net"]}
        assert KernelBridge({}, Helper(nft_list=listed)).active_blocks() == {
            ("block_mac", MAC), ("block_ip", IP), ("rate_limit", "192.168.50.9"), ("dns_block", "ads.example.net")}

    def test_a_website_block_without_a_resolver_is_taken_back(self):
        helper = Helper(dnsmasq_reload={"reloaded": False})
        with pytest.raises(HalUnavailable, match="dnsmasq is not running"):
            KernelBridge({}, helper).dns_block("ads.example.net")
        assert [verb for verb, _ in helper.calls] == ["dns.block", "dnsmasq.reload", "dns.unblock"]
        KernelBridge({}, Helper(dnsmasq_reload={"reloaded": True})).dns_block("ads.example.net")

    def test_only_the_rate_of_the_ruleset_can_be_asked_for(self):
        helper = Helper()
        with pytest.raises(HalError, match="only 512"):
            KernelBridge({}, helper).rate_limit(IP, 256)
        assert helper.calls == []
        KernelBridge({}, helper).rate_limit(IP, 512)
        ruleset = (ROOT / "deploy/nftables/sentrypi.nft").read_text(encoding="utf-8")
        assert ruleset.count(f"limit rate over {KernelBridge.RATE} kbytes/second") == 2


class TestScanMethod:
    @pytest.mark.parametrize(("uid", "method", "arguments"), [
        (0, "syn", "-sS"), (990, "connect", "-sT -PS80,443")])
    def test_a_syn_scan_is_only_asked_for_as_root(self, monkeypatch, uid, method, arguments):
        monkeypatch.setattr("sentrypi.hal.real.drivers.os.geteuid", lambda: uid, raising=False)
        assert NmapScanner.method("80,443") == (method, arguments)


class TestDeployment:
    @staticmethod
    def unit(name):
        text = (ROOT / "deploy/systemd" / name).read_text(encoding="utf-8")
        return [line for line in text.splitlines() if not line.startswith("#")]

    def test_the_application_can_reach_the_helper_socket(self):
        helper = self.unit("sentrypi-helper.service")
        assert {"User=root", "Group=sentrypi", "RuntimeDirectoryMode=0750"} <= set(helper)

    def test_only_the_helper_may_change_the_network(self):
        for name in ("sentrypi.service", "sentrypi-passive.service"):
            assert "NET_ADMIN" not in "\n".join(self.unit(name)), name

    def test_blocks_are_in_the_family_that_sees_bridged_frames(self):
        text = (ROOT / "deploy/nftables/sentrypi.nft").read_text(encoding="utf-8")
        bridge = text[text.rindex("table bridge sentrypi_pre {"):text.rindex("table inet sentrypi_fw {")]
        assert all(f"set {name} {{" in bridge for name in ("blocked_macs", "blocked_ips", "rate_limited_ips"))
        spec = importlib.util.spec_from_file_location("helper_16d", ROOT / "deploy/sentrypi_helper.py")
        helper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(helper)
        assert (helper.NFT_TABLE_BRIDGE, helper.RULESET_RATE) == ("bridge", KernelBridge.RATE)
