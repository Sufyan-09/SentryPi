"""Stage 19C.1, D04: what permits a block. Consent to monitoring neither permits one nor excuses one.

The firewall is the mock hardware layer; nothing here changes a rule of this machine.
"""

from __future__ import annotations

import pytest
from tests.integration.test_scan_and_remediation_security import (  # noqa: F401
    CAMERA,
    CAMERA_IP,
    TARGET,
    Appliance,
    _appliance,
    box,
)

from sentrypi.context import Application

GATEWAY = "192.168.1.1"
OUTSIDE = "203.0.113.7"


@pytest.fixture(params=["given", "never given", "withdrawn"])
def consent(box, request, monkeypatch):  # noqa: F811
    """Every rule below must hold in each of the three."""
    monkeypatch.setattr(Application, "is_live", property(lambda _self: True))  # example data needs no consent
    if request.param == "given":
        box.consent()
    elif request.param == "withdrawn":
        box.consent()
        assert box.ctx.withdraw_consent(actor="admin")
    return request.param


def blocks(box):  # noqa: F811
    return [c for c in box.enforced if c["op"] in ("block_mac", "block_ip", "rate_limit", "dns_block")]


class TestConsentIsNotWhatPermitsIt:
    def test_a_confirmed_block_of_a_device_works_in_every_case(self, box, consent):  # noqa: F811
        device = box.device()
        asked = box.request("block_mac", CAMERA, device_id=device.device_id)
        assert asked.status_code == 201 and blocks(box) == [], "asking does nothing"
        assert box.confirm(asked.get_json()).status_code == 200 and len(blocks(box)) == 1
        assert box.audit(asked.get_json()["action_id"])[0] == "requested"

    def test_so_does_one_of_an_address_on_the_internet(self, box, consent):  # noqa: F811
        assert box.confirm(box.request("block_ip", OUTSIDE).get_json()).status_code == 200

    @pytest.mark.parametrize("action", ["block_ip", "rate_limit"])
    def test_an_address_in_the_home_needs_monitoring_to_know_whose_it_is(self, box, consent, action):  # noqa: F811
        device = box.device()
        asked = box.request(action, CAMERA_IP, device_id=device.device_id)
        if consent == "given":
            assert box.confirm(asked.get_json()).status_code == 200
        else:
            assert asked.status_code == 400 and "Block the device itself" in asked.get_json()["error"]["message"]
            assert blocks(box) == []

    def test_a_withdrawal_between_asking_and_confirming(self, box):  # noqa: F811
        box.consent()
        device = box.device()
        address = box.request("block_ip", CAMERA_IP, device_id=device.device_id).get_json()
        itself = box.request("block_mac", CAMERA, device_id=device.device_id).get_json()
        box.ctx.withdraw_consent(actor="admin")
        assert box.confirm(address).status_code == 400 and blocks(box) == []
        assert box.confirm(itself).status_code == 200


class TestNothingIsExcused:
    @pytest.mark.parametrize("headers", [{}, {"X-CSRF-Token": "wrong"}])
    def test_the_csrf_token(self, box, consent, headers):  # noqa: F811
        assert box.post("remediation/request", headers, action="block_mac", target=TARGET).status_code == 403
        asked = box.request().get_json()
        assert box.confirm(asked, headers=headers).status_code == 403 and blocks(box) == []

    def test_a_signed_in_user(self, box, consent):  # noqa: F811
        answer = box.app.test_client().post("/api/v1/remediation/request", json={"action": "block_mac", "target": TARGET})
        assert answer.status_code in (401, 403) and blocks(box) == []

    @pytest.mark.parametrize("token", ["", "wrong", None, 5])
    def test_the_confirmation_token(self, box, consent, token):  # noqa: F811
        asked = box.request().get_json()
        body = {"action_id": asked["action_id"], "confirm_token": token}
        assert box.post("remediation/confirm", **body).status_code >= 400 and blocks(box) == []

    def test_the_session_that_asked(self, box, consent):  # noqa: F811
        asked = box.request().get_json()
        other = box.app.test_client()
        Appliance.login(other)
        answer = other.post("/api/v1/remediation/confirm",
                            json={k: asked[k] for k in ("action_id", "confirm_token")},
                            headers={"X-CSRF-Token": other.get_cookie("sentrypi_csrf").value})
        assert answer.status_code == 409 and blocks(box) == []

    def test_the_time_limit_and_the_single_use(self, box, consent):  # noqa: F811
        late, once = box.request().get_json(), box.request("block_ip", OUTSIDE).get_json()
        box.ctx.db.execute("UPDATE pending_actions SET expires_ts=1 WHERE action_id=?", (late["action_id"],))
        assert box.confirm(late).status_code == 409
        assert box.confirm(once).status_code == 200 and box.confirm(once).status_code == 409
        assert len(blocks(box)) == 1

    def test_protected_devices(self, box, consent, monkeypatch):  # noqa: F811
        monkeypatch.setattr(box.ctx.remediation.guard, "gateways", lambda: {GATEWAY})
        answer = box.request("block_ip", GATEWAY)
        assert answer.status_code == 400 and answer.get_json()["error"]["code"] == "protected_target"
        asked = box.request("block_ip", OUTSIDE).get_json()
        monkeypatch.setattr(box.ctx.remediation.guard, "gateways", lambda: {GATEWAY, OUTSIDE})
        assert box.confirm(asked).status_code == 400 and blocks(box) == []


class TestNothingBlocksByItself:
    def test_no_answer_about_consent_or_scans_touches_the_firewall(self, box):  # noqa: F811
        device = box.device(permitted=False)
        box.post("onboarding/consent", accepted=True)
        box.post(f"devices/{device.device_id}/scan-permission", accepted=True, nightly=True)
        box.post("scan/run", device_id=device.device_id)
        box.post(f"devices/{device.device_id}/scan-permission/withdraw")
        box.post("onboarding/consent/withdraw")
        box.ctx.tick()
        assert blocks(box) == [] and box.ctx.remediation.pending_actions() == []
        assert box.ctx.remediation.describe_availability()["auto_remediation"] is False

    def test_a_block_outlives_the_consent_and_can_still_be_undone(self, box):  # noqa: F811
        box.consent()
        device = box.device()
        asked = box.request("block_mac", CAMERA, device_id=device.device_id).get_json()
        box.confirm(asked)
        box.ctx.withdraw_consent(actor="admin")
        box.ctx.tick()
        assert CAMERA in box.ctx.hal.bridge.blocked_macs
        assert box.post("remediation/rollback", action_id=asked["action_id"]).status_code == 200
        assert CAMERA not in box.ctx.hal.bridge.blocked_macs
