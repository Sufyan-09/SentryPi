"""The Home dashboard: understandable, honest about what it does not know, and without technical detail."""

from __future__ import annotations

import json

from sentrypi.core.models import DeviceClass, TrustState

TECHNICAL = ("SR-04", "T1571", "203.0.113.9", "AA:BB:CC", "192.168.1.11", "CVE-2024-1111", "Technical detail", "4444")
EXPLAINED = ("WHAT HAPPENED: The camera contacted an unusual server.\n"
             "WHY IT MATTERS: It may have been taken over.\n"
             "WHAT TO DO: Restart the camera.\n"
             "Technical detail: rule SR-04, dst_ip=203.0.113.9, dst_port=4444")
TABS = ("overview", "devices", "audit", "system")


def _fill(box):
    box.device(1, device_class=DeviceClass.CAMERA, hostname="Door camera")
    box.device(2, hostname=None, vendor=None, trust=TrustState.UNKNOWN)
    box.alert(1, publish=False, device_id="dev-1", title="Door camera (192.168.1.11) contacted 203.0.113.9:4444",
              description="Rule SR-04 for aa:bb:cc:00:00:01", translation=EXPLAINED)


def _technical(text):
    return [value for value in TECHNICAL if value.lower() in text.lower()]


def _visit(t, tabs=TABS):
    for name in tabs:
        t.page.click(f".tab[data-tab={name}]")
        t.page.wait_for_timeout(700)


def test_no_technical_detail_reaches_the_page(tab, box, context):
    """Checked on the wire: every answer and the whole document, not only what is visible."""
    _fill(box)
    bodies = []
    context.on("response", lambda r: bodies.append(r) if "/api/v1/" in r.url and "stream" not in r.url else None)
    t = tab("layman")
    t.page.evaluate("window.got = []; stream.addEventListener('alert.new', (e) => got.push(e.data))")
    _visit(t)
    t.page.click(".tab[data-tab=devices]")
    t.page.click("[data-device-id=dev-1]")
    t.page.wait_for_selector("#drawer-body >> text=Block this device")
    box.alert(2, title="Something at 203.0.113.9", translation=EXPLAINED)
    t.until("got.length > 0")
    seen = {r.url.split("/api/v1")[1]: r.text() for r in bodies}
    assert len(seen) > 12
    seen["the page"] = t.page.evaluate("document.documentElement.outerHTML")
    seen["the stream"] = json.dumps(t.page.evaluate("got"))
    leaks = {where: _technical(body) for where, body in seen.items()}
    assert {where: found for where, found in leaks.items() if found} == {}


def test_professional_data_leaves_the_page_with_the_mode(tab, box):
    _fill(box)
    t = tab("pro")
    t.page.click(".tab[data-tab=soc]")
    t.page.click("#soc-rows tr[data-alert-id]")
    t.page.click(".tab[data-tab=system]")
    t.until("document.querySelector('#rules-list').textContent.includes('SR-04')")
    t.page.click(".tab[data-tab=devices]")
    t.page.click("[data-device-id=dev-1]")
    t.until("document.querySelector('#drawer-body').textContent.includes('AA:BB:CC')")
    t.page.evaluate("setMode('layman')")
    t.until("state.mode === 'layman' && document.querySelector('#drawer-title').textContent === 'Door camera'")
    t.page.wait_for_timeout(1500)
    left = t.page.evaluate("document.body.textContent + JSON.stringify([state, soc])")
    assert _technical(left) == []
    assert t.page.is_visible("#device-drawer"), "the open device stays open, in the words of the new mode"


def test_the_professional_api_refuses_home(tab, box):
    t = tab("layman")
    for path in ("soc/overview", "soc/alerts", "soc/rules", "soc/network", "soc/attack", "mitre"):
        got = t.page.evaluate("(p) => fetch('/api/v1/' + p).then(async (r) => [r.status, (await r.json()).error.code])", path)
        assert got == [403, "pro_mode_required"], path


def test_an_alert_separates_what_was_seen_from_what_it_can_mean(tab, box):
    _fill(box)
    t = tab("layman")
    t.page.wait_for_selector(".alert-open")
    pairs = t.page.evaluate("""[...document.querySelectorAll('.alert-open .translation dt')]
        .map((d) => [d.textContent, d.nextElementSibling.textContent])""")
    assert pairs == [
        ["What SentryPi saw", "The camera contacted an unusual server."],
        ["What it can mean", "It may have been taken over."],
        ["What you can do", "Restart the camera."]]
    assert "Door camera" in t.text(".alert-open h3")


def test_devices_are_described_in_plain_words(tab, box):
    _fill(box)
    t = tab("layman")
    t.page.click(".tab[data-tab=devices]")
    grid = t.text("#device-grid").lower()
    assert "confirmed" in grid
    assert "not reviewed" in grid
    t.page.click("[data-device-id=dev-1]")
    t.until("document.querySelector('#drawer-live')")
    assert "Looks like: camera" in t.text("#drawer-live")
    t.page.click("[data-close-drawer]")
    t.page.click("[data-device-id=dev-2]")
    t.until("document.querySelector('#drawer-live')")
    assert "Not identified" in t.text("#drawer-live")


def test_services_in_plain_words(tab, box):
    t = tab("layman")
    t.page.click(".tab[data-tab=system]")
    t.page.wait_for_selector("#services-list [data-service=suricata]")
    text = t.text("#services-list")
    assert "Attack detection" in text
    assert "Not set up." in text
    assert "example data" in text, "mock hardware is not a working network"
    for word in ("Suricata", "Zeek", "Snort", "/var/", "rejected"):
        assert word not in text


def test_blocking_and_undoing_a_device(tab, box):
    """The whole way through the page, on mock hardware: nothing on a network is touched."""
    _fill(box)
    t = tab("layman")
    t.page.click(".tab[data-tab=devices]")
    t.page.click("[data-device-id=dev-1]")
    t.page.click("#drawer-body >> text=Block this device")
    t.page.wait_for_selector("#modal:not([hidden])")
    assert "Door camera" in t.text("#modal")
    assert "AA:BB" not in t.text("#modal").upper()
    assert box.ctx.bridge.status()["rules"] == []
    t.page.click("#modal-confirm")
    t.until("document.querySelector('#toasts').textContent.includes('Applied')")
    assert len(box.ctx.bridge.status()["rules"]) == 1
    t.page.evaluate("closeDrawer()")
    t.page.click(".tab[data-tab=audit]")
    t.until("document.querySelector('#audit-rows').textContent.includes('Door camera')")
    assert "Block device" in t.text("#audit-rows")
    t.page.click("#audit-rows button:has-text('Undo')")
    assert "Door camera" in t.text("#modal")
    t.page.click("#modal-confirm")
    t.until("document.querySelector('#toasts').textContent.includes('Undone')")
    assert box.ctx.bridge.status()["rules"] == []
    t.until("!document.querySelector('#audit-rows button')")


def test_cancelling_changes_nothing(tab, box):
    _fill(box)
    t = tab("layman")
    t.page.click(".tab[data-tab=devices]")
    t.page.click("[data-device-id=dev-1]")
    t.page.click("#drawer-body >> text=Block this device")
    t.page.wait_for_selector("#modal:not([hidden])")
    t.page.click("#modal-cancel")
    assert t.page.is_hidden("#modal")
    assert box.ctx.bridge.status()["rules"] == []


def test_a_confirmation_does_not_open_after_signing_out(tab, box):
    _fill(box)
    t = tab("layman")
    t.page.click(".tab[data-tab=devices]")
    t.page.click("[data-device-id=dev-1]")
    box.fail("/api/v1/remediation/request", None, method="POST", delay=1)
    t.page.click("#drawer-body >> text=Block this device")
    t.page.evaluate("signOut({ revoke: true })")
    t.page.wait_for_timeout(1800)
    assert t.page.is_hidden("#modal")
    assert t.page.is_visible("#login-view")
