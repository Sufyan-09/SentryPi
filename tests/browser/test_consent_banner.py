"""Consent to monitoring in both consoles (OBS-16D-01)."""

from __future__ import annotations

import pytest

from sentrypi.services.onboarding.consent import CONSENT_VERSION


def give(t):
    t.page.wait_for_selector("#consent-banner:not([hidden])")
    assert t.page.locator("#consent-banner button").is_disabled(), "nothing is agreed to by one click"
    t.page.check("#consent-check")
    t.page.click("#consent-banner button")
    t.page.wait_for_selector("#consent-banner", state="hidden")


def withdraw(t):
    t.page.click("nav [data-tab=system]")
    t.page.click("#consent-withdraw")
    t.page.click("#modal-confirm")
    t.page.wait_for_selector("#toasts >> text=Monitoring has stopped")


@pytest.mark.parametrize("mode", ["layman", "pro"])
def test_giving_and_withdrawing(tab, box, mode):
    box.ctx.settings_repo.set("onboarding", {"completed": True})
    t = tab(mode)
    assert "co-owners, or co-users" in t.text("#consent-banner")
    give(t)
    assert box.ctx.consent.given()
    withdraw(t)
    assert not box.ctx.consent.given() and not box.ctx.hal.packet_source.running
    t.page.wait_for_selector("#consent-banner:not([hidden]) >> text=SentryPi is not monitoring this network")
    assert "does not monitor or scan" in t.text("#consent-state")
    assert "Withdrawn" in t.text("#consent-dl") and "Given" in t.text("#consent-dl")
    assert t.page.locator("#consent-withdraw").is_hidden()
    t.page.click("nav [data-tab=overview]")
    t.until("document.querySelector('#dial-center').textContent.includes('Not listening')")
    assert "All quiet" not in t.text("#dial-center")
    give(t)
    t.until("document.querySelector('#dial-center').textContent.includes('All quiet')")


def test_other_tabs_are_told(tab, box):
    first, second = tab(), tab()
    withdraw(first)
    second.page.wait_for_selector("#consent-banner:not([hidden])")
    give(second)
    first.page.wait_for_selector("#consent-banner", state="hidden")


def test_an_earlier_answer_is_asked_again_and_says_why(tab, box):
    box.ctx.settings_repo.set("onboarding", {"consent": True, "consent_by": "admin", "consent_at": 1.0, "completed": True})
    t = tab()
    assert "earlier explanation" in t.text("#consent-banner")
    give(t)
    assert [h["version"] for h in box.ctx.consent.describe()["consent_history"]] == [1, CONSENT_VERSION]


def test_the_activity_log_shows_it(tab, box):
    t = tab()
    withdraw(t)
    t.page.click("nav [data-tab=audit]")
    t.until("document.querySelector('#audit-rows').textContent.includes('Consent to monitoring')")
    assert "this network" in t.text("#audit-rows") and "withdrawn" in t.text("#audit-rows")


def test_a_failed_withdrawal_is_not_shown_as_done(tab, box):
    t = tab()
    box.fail("/api/v1/onboarding/consent/withdraw", 503, method="POST")
    t.page.click("nav [data-tab=system]")
    t.page.click("#consent-withdraw")
    t.page.click("#modal-confirm")
    t.page.wait_for_selector("#toasts >> text=Something is wrong here")
    assert box.ctx.consent.given() and "Given" in t.text("#consent-state")


@pytest.mark.parametrize("mode", ["layman", "pro"])
def test_an_address_that_changed_hands_reads_calmly(tab, box, mode):
    """OBS-16C-01: the low SR-20 alert, in both consoles."""
    from sentrypi.core.models import Severity
    from sentrypi.services.llm.templates import render_template

    box.device()
    alert = box.alert(rule_id="SR-20", severity=Severity.LOW, title="Address changed hands on device-1", device_id="dev-1",
                      publish=False, evidence={"ip": "192.168.1.11", "evidence_strength": "weak"})
    box.ctx.alerts.set_translation(alert.alert_id, render_template(alert), "done")
    t = tab(mode)
    t.until("document.querySelector('#alert-feed').textContent.includes('passed from one device to another')")
    assert ("192.168.1.11" in t.text("#alert-feed")) is (mode == "pro")
