"""DEF-11-01: a part missing from the page must not stop the updates of the other parts."""

from __future__ import annotations

import pytest

LIMITED = {"state": "capturing", "simulated": False, "visibility": {
    "state": "limited", "title": "SentryPi hears only part of your network", "detail": "Traffic between devices is missing."}}


def _limited(box):
    box.status_event(capture={**box.ctx.capture_status(), **LIMITED})


@pytest.mark.parametrize("mode", ["layman", "pro"])
def test_a_missing_note_is_made_again_and_everything_else_updates(tab, box, mode):
    t = tab(mode)
    t.page.evaluate("document.querySelector('#visibility-note').remove(); document.querySelector('#vitals').textContent = 'OLD'")
    box.status_event()
    t.until("!document.querySelector('#vitals').textContent.includes('OLD')")
    _limited(box)
    t.until("document.querySelector('#visibility-note')?.hidden === false")
    assert "hears only part of your network" in t.text("#visibility-note")
    assert "Partial view" in t.text("#dial-center")
    box.status_event()  # and it goes away again
    t.until("document.querySelector('#visibility-note').hidden")


@pytest.mark.parametrize("selector", [
    "#vitals", "#visibility-note", "#dial-center", "#dial", "#warnings", "#env-pill", "#alert-feed", "#services-list",
    "#severity-counts", "#queue-feed", "#device-grid", "#data-note", "#service-note", "#stream-state",
])
def test_any_missing_part_leaves_the_others_alive(tab, box, selector):
    t = tab("layman")
    t.page.evaluate("(s) => document.querySelector(s).remove()", selector)
    for _ in range(3):
        box.status_event()
    box.device(1)
    box.ctx.bus.publish("device.updated", {})
    box.alert(1)
    probe = "#alert-feed" if selector != "#alert-feed" else "#severity-counts"
    wanted = "Alert number 1" if probe == "#alert-feed" else "1"
    t.page.wait_for_function("([s, w]) => document.querySelector(s).textContent.includes(w)", arg=[probe, wanted])
    assert t.page.evaluate("streamLive")


def test_a_replaced_part_is_updated_too(tab, box):
    t = tab("pro")
    t.page.evaluate("""() => { for (const id of ['vitals', 'visibility-note']) {
        const old = document.getElementById(id); const copy = old.cloneNode(false); copy.dataset.copy = '1'; old.replaceWith(copy); } }""")
    _limited(box)
    t.until("document.querySelector('#visibility-note[data-copy]').textContent.includes('only part')")
    t.until("document.querySelector('#vitals[data-copy]').children.length > 0")


def test_the_page_works_when_a_part_is_missing_from_the_start(tab, box, context):
    """The retained page of an older version, which lacks what this script knows."""
    context.route("**/console", _older_page)
    t = tab("layman")
    assert t.page.evaluate("document.querySelector('#service-note') !== null") is True
    _limited(box)
    t.until("document.querySelector('#visibility-note')?.hidden === false")


def _older_page(route):
    response = route.fetch()
    body = response.text()
    for part in ("visibility-note", "data-note", "service-note"):
        body = "\n".join(line for line in body.split("\n") if f'id="{part}"' not in line)
    body = body.replace('<ul id="services-list" class="feed compact"></ul>', "")
    route.fulfill(response=response, body=body)


def test_status_events_through_mode_changes(tab, box):
    t = tab("layman")
    for mode in ("pro", "layman", "pro"):
        _limited(box)
        t.choose(mode)
        t.until(f"document.body.dataset.mode === '{mode}'")
        box.status_event()
        t.until("document.querySelector('#visibility-note').hidden")


def test_a_broken_event_does_not_stop_the_next(tab, box):
    t = tab("layman")
    box.status_event(capture={"visibility": None}, health={"cpu_temp_c": "hot"})
    box.alert(1)
    t.until("document.querySelector('#alert-feed').textContent.includes('Alert number 1')")
    t.errors.clear()  # the page reports the event that it could not use, in the browser's console only
    box.status_event()
    t.until("document.querySelector('#vitals').children.length > 0")
