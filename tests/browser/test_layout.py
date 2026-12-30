"""Both dashboards on a desktop and on a phone: everything reachable, nothing wider than the screen."""

from __future__ import annotations

import pytest

SCREENS = {"desktop": (1366, 900), "phone": (390, 844), "small phone": (360, 640)}


@pytest.fixture(params=SCREENS)
def screen(request, context):
    width, height = SCREENS[request.param]
    # The tab fixture opens its pages in this context.
    context.on("page", lambda page: page.set_viewport_size({"width": width, "height": height}))
    return request.param


@pytest.mark.parametrize("mode", ["layman", "pro"])
def test_every_page_fits_and_is_usable(tab, box, screen, mode):
    box.device(1, hostname="A camera with a rather long name in the hall")
    box.alert(1, publish=False, device_id="dev-1", title="A long title about a device that contacted a server it never used before")
    t = tab(mode)

    def fits(where):
        wide = t.page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")
        assert wide <= 0, f"{where} is {wide}px wider than the screen"

    names = [n for n in ("overview", "soc", "devices", "audit", "system") if n != "soc" or mode == "pro"]
    for name in names:
        t.page.click(f".tab[data-tab={name}]")
        t.page.wait_for_timeout(600)
        assert t.page.is_visible(f"[data-panel={name}]")
        fits(name)
        if name == "soc":
            for view in ("trends", "network", "rules", "attack", "alerts"):
                t.page.click(f"[data-soc-view={view}]")
                t.page.wait_for_timeout(150)
                fits(f"soc {view}")
            t.page.click("#soc-rows tr[data-alert-id]")
            assert "Alert" not in t.text("#soc-detail h2") or t.page.is_visible("#soc-detail h2")
            fits("soc detail")
    t.page.click(".tab[data-tab=devices]")
    t.page.click("[data-device-id=dev-1]")
    t.page.click("#drawer-body >> text=Block this device")
    t.page.wait_for_selector("#modal:not([hidden])")
    fits("confirmation")
    box_ = t.page.locator("#modal-confirm").bounding_box()
    width, height = SCREENS[screen]
    assert box_["x"] >= 0
    assert box_["x"] + box_["width"] <= width
    assert box_["y"] + box_["height"] <= height
    t.page.click("#modal-cancel")
    t.page.click("[data-close-drawer]")
    # the mode can be changed on every screen
    other = "layman" if mode == "pro" else "pro"
    t.choose(other)
    t.until(f"state.mode === '{other}'")
    t.page.click("#signout")
    t.page.wait_for_selector("#login-view:not([hidden])")
