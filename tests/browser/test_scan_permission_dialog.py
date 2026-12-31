"""Allowing SentryPi to check one device, in both consoles (Stage 19C.1, D03)."""

from __future__ import annotations

import pytest


def drawer(t):
    t.page.evaluate("openDevice('dev-1')")
    t.page.wait_for_selector("text=Allow checks of this device")


@pytest.mark.parametrize("mode", ["layman", "pro"])
def test_giving_using_and_withdrawing(tab, box, mode):
    device = box.device(1, hostname="Door camera")
    refusal = lambda: box.ctx.scan_permissions.refusal(box.ctx.devices.get(device.device_id), box.ctx.clock.now())  # noqa: E731
    t = tab(mode)
    drawer(t)
    t.page.click("text=Allow checks of this device")
    t.page.wait_for_selector("#modal:not([hidden])")
    body = t.text("#modal-body")
    assert "separate from the consent to monitoring" in body and "this device only" in body
    assert t.page.locator("#modal-confirm").is_disabled(), "nothing is allowed by one click"
    t.page.check("#scan-agree")
    t.page.select_option("#scan-days", "7")
    t.page.click("#modal-confirm")
    t.page.wait_for_selector("text=Allowed by admin until")
    assert refusal() is None and box.ctx.hal.scanner.calls == []
    record = box.ctx.settings_repo.get("scan_permissions")[device.device_id]
    assert record["until"] - record["at"] == 7 * 86400 and record["nightly"] is False
    t.page.click("text=Withdraw permission")
    t.page.wait_for_selector("text=Allow checks of this device")
    assert refusal()


def test_cancelling_allows_nothing(tab, box):
    box.device(1, hostname="Door camera")
    t = tab()
    drawer(t)
    t.page.click("text=Allow checks of this device")
    t.page.check("#scan-agree")
    t.page.click("#modal-cancel")
    t.page.wait_for_selector("#modal", state="hidden")
    assert not box.ctx.settings_repo.get("scan_permissions")


def test_a_storage_problem_is_shown_as_critical(tab, box, monkeypatch):
    monkeypatch.setattr(box.ctx.permits, "write", lambda *_a: (_ for _ in ()).throw(OSError("disk is read-only")))
    box.device(1, hostname="Door camera")
    t = tab()
    drawer(t)
    t.page.click("text=Allow checks of this device")
    t.page.check("#scan-agree")
    t.page.click("#modal-confirm")
    t.page.wait_for_selector("#toasts >> text=could not be stored")
    assert not box.ctx.settings_repo.get("scan_permissions")
