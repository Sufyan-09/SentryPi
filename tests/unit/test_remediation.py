"""M13 — remediation (T-RM-01…T-RM-06, NFR-10)."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from sentrypi.hal.mock import Faults, build
from sentrypi.services.bridge.manager import BridgeManager
from sentrypi.services.remediation.service import (
    ConfirmationRequired,
    InvalidTarget,
    RemediationService,
)
from sentrypi.sim.scenarios import load_scenario

NOW = 1_700_000_000.0


@pytest.fixture
def service(settings, repos):
    bundle = build(settings, load_scenario("quiet_home"), Faults())
    bundle.bridge.create("a", "b")
    bundle.bridge.calls.clear()  # setup is not a driver call under test
    manager = BridgeManager(bundle.bridge, bundle.watchdog, watchdog_s=5)
    svc = RemediationService(
        bridge=manager, pending=repos.pending, audit=repos.remediation, devices=repos.devices
    )
    return svc, bundle


class TestConfirmation:
    def test_t_rm_01_requesting_does_not_touch_the_kernel(self, service):
        svc, bundle = service
        svc.request(action="block_mac", target="84:0D:8E:AA:BB:CC", actor="admin", now=NOW)
        assert bundle.bridge.blocked_macs == set()
        assert bundle.bridge.calls_of("block_mac") == []

    def test_t_rm_01_confirming_without_a_token_is_refused(self, service):
        svc, bundle = service
        request = svc.request(action="block_mac", target="84:0D:8E:AA:BB:CC", actor="admin", now=NOW)
        with pytest.raises(ConfirmationRequired):
            svc.confirm(request.action_id, "", actor="admin", now=NOW)
        assert bundle.bridge.blocked_macs == set()

    def test_t_rm_01_a_wrong_token_is_refused_and_audited(self, service):
        svc, bundle = service
        request = svc.request(action="block_mac", target="84:0D:8E:AA:BB:CC", actor="admin", now=NOW)
        with pytest.raises(ConfirmationRequired):
            svc.confirm(request.action_id, "guessing", actor="admin", now=NOW)
        assert bundle.bridge.blocked_macs == set()
        statuses = [e["status"] for e in svc.audit.for_action(request.action_id)]
        assert "rejected" in statuses

    def test_an_unknown_action_id_is_refused(self, service):
        svc, _bundle = service
        with pytest.raises(ConfirmationRequired):
            svc.confirm("ra-does-not-exist", "token", actor="admin", now=NOW)

    def test_t_rm_02_confirming_applies_the_action_exactly_once(self, service):
        svc, bundle = service
        request = svc.request(action="block_mac", target="84:0D:8E:AA:BB:CC", actor="admin", now=NOW)
        result = svc.confirm(request.action_id, request.confirm_token, actor="admin", now=NOW)
        assert result["ok"] is True
        assert bundle.bridge.blocked_macs == {"84:0D:8E:AA:BB:CC"}
        assert len(bundle.bridge.calls_of("block_mac")) == 1

    def test_t_rm_02_replaying_a_confirmation_is_refused(self, service):
        svc, bundle = service
        request = svc.request(action="block_mac", target="84:0D:8E:AA:BB:CC", actor="admin", now=NOW)
        svc.confirm(request.action_id, request.confirm_token, actor="admin", now=NOW)
        with pytest.raises(ConfirmationRequired):
            svc.confirm(request.action_id, request.confirm_token, actor="admin", now=NOW)
        assert len(bundle.bridge.calls_of("block_mac")) == 1

    def test_t_rm_01_an_expired_request_cannot_be_confirmed(self, service):
        svc, bundle = service
        request = svc.request(action="block_mac", target="84:0D:8E:AA:BB:CC", actor="admin", now=NOW)
        with pytest.raises(ConfirmationRequired, match="window"):
            svc.confirm(request.action_id, request.confirm_token, actor="admin",
                        now=NOW + svc.pending_ttl_s + 1)
        assert bundle.bridge.blocked_macs == set()


class TestActions:
    def test_block_ip_and_rate_limit_work(self, service):
        svc, bundle = service
        for action, target, params in [
            ("block_ip", "192.168.50.41", {}),
            ("rate_limit", "192.168.50.42", {"kbps": 256}),
            ("dns_block", "ads.example.net", {}),
        ]:
            request = svc.request(action=action, target=target, actor="admin",
                                  params=params, now=NOW)
            assert svc.confirm(request.action_id, request.confirm_token,
                               actor="admin", now=NOW)["ok"] is True
        assert "192.168.50.41" in bundle.bridge.blocked_ips
        assert bundle.bridge.rate_limits["192.168.50.42"] == 256
        assert "ads.example.net" in bundle.bridge.dns_blocks

    def test_rollback_restores_the_previous_state(self, service):
        svc, bundle = service
        request = svc.request(action="block_mac", target="84:0D:8E:AA:BB:CC", actor="admin", now=NOW)
        svc.confirm(request.action_id, request.confirm_token, actor="admin", now=NOW)
        assert bundle.bridge.blocked_macs

        result = svc.rollback(request.action_id, actor="admin", now=NOW)
        assert result["ok"] is True
        assert bundle.bridge.blocked_macs == set()

    def test_t_rm_06_rollback_is_recorded_against_the_original(self, service):
        svc, _bundle = service
        request = svc.request(action="block_mac", target="84:0D:8E:AA:BB:CC", actor="admin", now=NOW)
        svc.confirm(request.action_id, request.confirm_token, actor="admin", now=NOW)
        svc.rollback(request.action_id, actor="admin", now=NOW)
        entries = svc.audit.for_action(request.action_id)
        assert "rolled_back" in [e["status"] for e in entries]

    def test_a_rollback_needs_an_executed_action(self, service):
        svc, _bundle = service
        request = svc.request(action="block_mac", target="84:0D:8E:AA:BB:CC", actor="admin", now=NOW)
        with pytest.raises(ConfirmationRequired):
            svc.rollback(request.action_id, actor="admin", now=NOW)

    def test_a_completed_rollback_cannot_be_repeated(self, service):
        """Idempotency: the pending row must move to rolled_back, not stay executed."""
        svc, bundle = service
        request = svc.request(action="block_mac", target="84:0D:8E:AA:BB:CC", actor="admin", now=NOW)
        svc.confirm(request.action_id, request.confirm_token, actor="admin", now=NOW)

        assert svc.rollback(request.action_id, actor="admin", now=NOW)["ok"] is True
        assert svc.pending.get(request.action_id).status == "rolled_back"
        assert bundle.bridge.blocked_macs == set()

        with pytest.raises(ConfirmationRequired):
            svc.rollback(request.action_id, actor="admin", now=NOW)

    def test_only_the_requesting_operator_may_confirm(self, service):
        svc, bundle = service
        request = svc.request(action="block_mac", target="84:0D:8E:AA:BB:CC", actor="admin", now=NOW)
        with pytest.raises(ConfirmationRequired):
            svc.confirm(request.action_id, request.confirm_token, actor="someone-else", now=NOW)
        assert bundle.bridge.blocked_macs == set()


class TestInputValidation:
    @pytest.mark.parametrize(
        "action,target",
        [
            ("block_mac", "not-a-mac"),
            ("block_mac", "AA:BB:CC:DD:EE:FF; rm -rf /"),
            ("block_ip", "192.168.50.999"),
            ("block_ip", "$(reboot)"),
            ("dns_block", ""),
            ("dns_block", "evil.example.net; reboot"),
            ("dns_block", "a/../../etc/passwd"),
        ],
    )
    def test_t_api_03_malformed_targets_are_rejected_before_any_driver_call(self, service, action, target):
        svc, bundle = service
        with pytest.raises(InvalidTarget):
            svc.request(action=action, target=target, actor="admin", now=NOW)
        assert bundle.bridge.calls == []

    def test_an_unsupported_action_is_rejected(self, service):
        svc, _bundle = service
        with pytest.raises(InvalidTarget):
            svc.request(action="disable_firewall", target="x", actor="admin", now=NOW)

    def test_rate_limit_bounds_are_enforced(self, service):
        svc, _bundle = service
        with pytest.raises(InvalidTarget):
            svc.request(action="rate_limit", target="192.168.50.41", actor="admin",
                        params={"kbps": 0}, now=NOW)


class TestAudit:
    def test_t_rm_03_every_action_has_a_complete_audit_row(self, service):
        svc, _bundle = service
        request = svc.request(action="block_mac", target="84:0D:8E:AA:BB:CC", actor="admin",
                              device_id="dev-1", alert_id="al-1", now=NOW)
        svc.confirm(request.action_id, request.confirm_token, actor="admin", now=NOW)
        entry = svc.audit.for_action(request.action_id)[-1]
        for field in ("action", "target", "actor", "status", "device_id", "alert_id", "params"):
            assert field in entry
        assert entry["actor"] == "admin"

    def test_t_rm_04_the_log_rejects_updates_and_deletes(self, repos, db):
        repos.remediation.append(action_id="x", action="block_mac", target="AA", actor="u",
                                 status="executed", ts=NOW)
        with pytest.raises(Exception, match="append-only"):
            db.execute("UPDATE remediation_log SET status='tampered' WHERE id=1")
        with pytest.raises(Exception, match="append-only"):
            db.execute("DELETE FROM remediation_log WHERE id=1")

    def test_the_log_is_hash_chained(self, service, repos):
        svc, _bundle = service
        for index in range(3):
            request = svc.request(action="block_ip", target=f"192.168.50.{index + 10}",
                                  actor="admin", now=NOW + index)
            svc.confirm(request.action_id, request.confirm_token, actor="admin", now=NOW + index)
        assert svc.verify_audit()["ok"] is True

    def test_out_of_band_tampering_is_detected(self, service, repos, db):
        """The triggers block the API; the chain catches a direct file edit."""
        svc, _bundle = service
        request = svc.request(action="block_mac", target="84:0D:8E:AA:BB:CC", actor="admin", now=NOW)
        svc.confirm(request.action_id, request.confirm_token, actor="admin", now=NOW)

        db.raw.execute("DROP TRIGGER remediation_log_no_update")
        db.raw.execute("UPDATE remediation_log SET status='looks-fine' WHERE id=1")
        result = svc.verify_audit()
        assert result["ok"] is False and result["first_bad_row"] is not None

    def test_t_rm_05_no_code_path_executes_an_action_automatically(self):
        """NFR-10: nothing but a human confirmation may call ``execute``."""
        source = Path(__file__).resolve().parents[2] / "src" / "sentrypi"
        callers = []
        for path in source.rglob("*.py"):
            if path.name == "service.py" and path.parent.name == "remediation":
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.Attribute)
                    and node.attr in {
                        "execute", "confirm", "block_mac", "block_ip", "rate_limit", "dns_block"
                    }
                    and isinstance(node.value, ast.Name)
                    and node.value.id in {"remediation", "ctx", "self", "app", "svc"}
                ):
                    callers.append(f"{path.name}:{node.lineno} {node.attr}")
        offenders = [
            entry for entry in callers
            if "routes.py" not in entry and "manager.py" not in entry and "test" not in entry
        ]
        assert offenders == [], (
            "only the API layer (acting on a human click) may trigger remediation: "
            + ", ".join(offenders)
        )

    def test_destructive_actions_always_require_confirmation(self, service):
        svc, _bundle = service
        assert svc.describe_availability()["requires_confirmation"] is True
        assert svc.describe_availability()["auto_remediation"] is False

    def test_firmware_updates_are_information_only(self, service):
        svc, _bundle = service
        note = svc.describe_availability()["note"]
        assert "never pushes firmware" in note


class TestFailureHandling:
    def test_a_driver_failure_is_recorded_as_failed(self, settings, repos):
        bundle = build(settings, load_scenario("quiet_home"), Faults())
        bundle.bridge.create("a", "b")
        manager = BridgeManager(bundle.bridge, bundle.watchdog, watchdog_s=5)

        def explode(mac):
            from sentrypi.hal.errors import HalError

            raise HalError("nft rejected the rule", operation="nft.block_mac")

        bundle.bridge.block_mac = explode  # type: ignore[method-assign]
        svc = RemediationService(bridge=manager, pending=repos.pending,
                                 audit=repos.remediation, devices=repos.devices)
        request = svc.request(action="block_mac", target="84:0D:8E:AA:BB:CC", actor="admin", now=NOW)
        result = svc.confirm(request.action_id, request.confirm_token, actor="admin", now=NOW)
        assert result["ok"] is False
        assert svc.audit.for_action(request.action_id)[-1]["status"] == "failed"
