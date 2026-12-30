"""A request that failed is not a zero, an empty list or an all-clear."""

from __future__ import annotations

import pytest


@pytest.mark.parametrize("status", [503, "drop"])
@pytest.mark.parametrize("mode", ["layman", "pro"])
def test_nothing_loaded_is_said_and_not_shown_as_nothing_there(tab, box, mode, status):
    box.device(1)
    box.alert(1, publish=False)
    t = tab(mode)
    box.fail(r"/api/v1/(alerts|alerts/summary|devices|status|map|onboarding/state|services)", status)
    t.page.reload()
    t.ready()
    t.until("document.querySelector('#data-note').hidden === false")
    page = t.text("#app")
    for claim in ("All quiet", "Watching 0", "No open alerts", "Nothing new", "disk 0", "not throttled"):
        assert claim not in page
    assert "could not be loaded. This is not the same as none." in t.text("#alert-feed")
    assert "could not be loaded" in t.text("#queue-feed")
    assert "Not known" in t.text("#dial-center")
    assert "1\nHigh" in t.text("#severity-counts"), "the stream has sent the true counts"
    assert "health unknown" in t.text("#vitals")
    t.page.click(".tab[data-tab=devices]")
    assert "could not be loaded" in t.text("#device-grid")
    box.heal()
    t.page.evaluate("refreshAll()")
    t.until("document.querySelector('#data-note').hidden")
    assert "device-1" in t.text("#device-grid")
    t.page.click(".tab[data-tab=overview]")
    assert "Alert number 1" in t.text("#alert-feed")


def test_unknown_counts_are_not_zeros(tab, box):
    t = tab("layman")
    box.fail(r"/api/v1/(alerts/summary|events/stream)", 503)
    t.page.reload()
    t.page.wait_for_selector("#device-grid[data-ready]", state="attached")
    counts = t.text("#severity-counts")
    assert counts.count("–") == 5
    assert "0" not in counts
    assert "alert counts" in t.text("#data-note")


@pytest.mark.parametrize("mode", ["layman", "pro"])
def test_known_values_stay_and_are_marked_as_old(tab, box, mode):
    box.device(1)
    box.alert(1, publish=False)
    t = tab(mode)
    t.until("state.known.has('alerts') && state.known.has('devices') && state.counts")
    counts = t.text("#severity-counts")
    box.fail(r"/api/v1/(alerts|alerts/summary|devices)", 503)
    t.page.evaluate("Promise.allSettled([refreshAlerts({ counts: true }), refreshDevices()])")
    t.until("document.querySelector('#data-note').hidden === false")
    note = t.text("#data-note")
    assert "alerts" in note
    assert "devices" in note
    assert t.text("#severity-counts") == counts
    assert "Alert number 1" in t.text("#alert-feed")
    assert "Not up to date since" in t.text("#dial-center")


def test_one_failing_part_leaves_the_others(tab, box):
    box.device(1)
    box.alert(1, publish=False)
    t = tab("layman")
    box.fail("/api/v1/devices", 500)
    t.page.reload()
    t.ready()
    t.until("document.querySelector('#alert-feed').textContent.includes('Alert number 1')")
    assert "devices" in t.text("#data-note")
    assert "The devices are not known yet" in t.text("#dial-center") or "Not up to date" in t.text("#dial-center")


def test_the_activity_log_and_system_page_say_when_they_failed(tab, box):
    t = tab("pro")
    box.fail(r"/api/v1/(remediation/.*|diagnostics|rules|capture|backups|mutes|services)", 503)
    t.page.click(".tab[data-tab=audit]")
    t.until("document.querySelector('#audit-rows').textContent.includes('could not be loaded')")
    assert "not checked" in t.text("#audit-integrity")
    assert "No actions" not in t.text("[data-panel=audit]")
    t.page.click(".tab[data-tab=system]")
    for part in ("system-dl", "capture-dl", "rules-list", "backups-list"):
        t.until(f"document.querySelector('#{part}').textContent.includes('Could not be loaded')")
    t.until("document.querySelector('#services-list').textContent.includes('not known which parts are working')")


def test_the_soc_says_when_it_failed(tab, box):
    box.alert(1, publish=False)
    t = tab("pro")
    box.fail(r"/api/v1/soc/.*", 503)
    t.page.click(".tab[data-tab=soc]")
    t.until("document.querySelector('#soc-rows').textContent.includes('could not be loaded')")
    assert "The numbers could not be loaded" in t.text("#soc-kpis")
    assert "0 alerts shown" not in t.text("#soc-count")
    t.page.click("[data-soc-view=trends]")
    assert "not known whether the sensors work" in t.text("#soc-sensors")
    t.page.click("[data-soc-view=network]")
    assert "could not be loaded" in t.text("#soc-network-note")
    assert "0 connection" not in t.text("#soc-network-counts")
    t.page.click("[data-soc-view=rules]")
    assert "could not be loaded" in t.text("#soc-rule-rows")
    t.page.click("[data-soc-view=attack]")
    assert "could not be loaded" in t.text("#soc-attack-summary")
    box.heal()
    t.page.click(".tab[data-tab=overview]")
    t.page.click(".tab[data-tab=soc]")
    t.until("document.querySelector('#soc-rows').textContent.includes('Alert number 1')")


def test_an_answer_that_cannot_be_read_is_a_failure(tab, box, context):
    t = tab("layman")
    context.route("**/api/v1/devices", lambda route: route.fulfill(status=200, body="<html>a proxy's page</html>"))
    t.page.evaluate("refreshDevices().catch(() => {})")
    t.until("document.querySelector('#data-note').hidden === false")
    assert "devices" in t.text("#data-note")
