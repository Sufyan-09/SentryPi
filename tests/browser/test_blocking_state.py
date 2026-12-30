"""Stage 16D: a block is offered only where it would do something, and an undo while it may be in force."""

from __future__ import annotations

import pytest

from sentrypi.hal.errors import HalError

MAC = "AA:BB:CC:00:00:01"


@pytest.mark.parametrize("mode", ["layman", "pro"])
def test_without_a_bridge_the_reason_stands_in_place_of_the_buttons(tab, box, monkeypatch, mode):
    box.device(hostname="kettle")
    monkeypatch.setattr(box.ctx.bridge, "simulated", False)
    t = tab(mode)
    t.page.evaluate("openDevice('dev-1')")
    t.page.wait_for_selector("#drawer-body >> text=a block would have no effect")
    assert t.page.locator("#drawer-body >> text=Block this device").count() == 0


@pytest.mark.parametrize("mode", ["layman", "pro"])
def test_an_action_nobody_can_vouch_for_is_not_called_done_and_can_be_undone(tab, box, monkeypatch, mode):
    box.device(hostname="kettle")

    def unreadable():
        raise HalError("nft")

    t = tab(mode)
    with monkeypatch.context() as broken:
        broken.setattr(box.ctx.hal.bridge, "active_blocks", unreadable)
        t.page.evaluate("openDevice('dev-1')")
        t.page.click("#drawer-body >> text=Block this device")
        t.page.click("#modal-confirm")
        t.page.wait_for_selector("#toasts >> text=not known whether this took effect")
    t.page.evaluate("refreshAudit()")
    t.until("document.querySelector('#audit-rows').textContent.includes('uncertain')")
    assert t.page.locator("#audit-rows button").count() == 1
    svc = box.ctx.remediation
    action_id = svc.history()[0]["action_id"]
    assert svc.rollback(action_id, actor="admin")["ok"]
    t.page.evaluate("refreshAudit()")
    t.until("!document.querySelector('#audit-rows button')")


def test_example_hardware_does_not_claim_that_a_device_was_cut_off(tab, box):
    box.device(hostname="kettle")
    t = tab()
    t.page.evaluate("openDevice('dev-1')")
    t.page.click("#drawer-body >> text=Block this device")
    t.page.click("#modal-confirm")
    t.page.wait_for_selector("#toasts >> text=no device was cut off")
    assert box.ctx.hal.bridge.blocked_macs == {MAC}
