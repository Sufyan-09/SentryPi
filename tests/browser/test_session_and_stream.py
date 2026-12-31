"""Sessions, the live connection, tabs that stay open, and events that repeat or arrive late."""

from __future__ import annotations

import pytest

STREAM = "/api/v1/events/stream"
TOASTS = "document.querySelector('#toasts').textContent"
FEED = "document.querySelector('#alert-feed').textContent"
RECORD = """() => { window.got = []; for (const name of ['alert.new', 'session.mode', 'session.ended'])
    stream.addEventListener(name, (e) => got.push([name, JSON.parse(e.data)])); }"""


def _signed_out(t, reason="Sign in again"):
    t.page.wait_for_selector("#login-view:not([hidden])", timeout=12000)
    assert t.page.is_hidden("#app")
    assert reason in t.text("#login-error")


# ── the connection ───────────────────────────────────────────────


def test_an_alert_arrives_over_the_real_stream(tab, box):
    t = tab("pro")
    t.page.evaluate(RECORD)
    alert = box.alert(1)
    t.until(f"{FEED}.includes('Alert number 1')")
    assert t.page.evaluate("got[0]")[1]["alert_id"] == alert.alert_id
    assert t.text("#stream-state") == "live"


@pytest.mark.parametrize("mode", ["layman", "pro"])
def test_an_interrupted_stream_recovers_and_catches_up(tab, box, mode):
    t = tab(mode)
    box.stop()
    t.until("document.querySelector('#stream-state').textContent === 'reconnecting'")
    box.alert(1)  # nobody hears this one
    box.start()
    t.until("streamLive", timeout=20000)
    t.until(f"{FEED}.includes('Alert number 1')", timeout=12000)
    t.until("document.querySelector('#data-note').hidden")
    assert t.shown_mode() == mode


def test_a_refused_stream_is_tried_again(tab, box):
    """The browser itself gives up when the server answers a reconnection with an error."""
    t = tab("layman")
    box.fail(STREAM, 503)
    box.cut_streams()
    t.until("!streamLive")
    t.page.wait_for_timeout(5000)
    box.heal()
    t.until("streamLive", timeout=20000)


def test_a_long_interruption_is_said(tab, box):
    t = tab("layman")
    box.fail(STREAM, 503)
    box.cut_streams()
    t.until("document.querySelector('#data-note').hidden === false", timeout=30000)
    assert "New alerts do not reach this page" in t.text("#data-note")
    assert "All quiet" not in t.text("#dial-center")
    box.heal()
    t.until("streamLive && document.querySelector('#data-note').hidden", timeout=40000)


# ── the end of a session ─────────────────────────────────────────


@pytest.mark.parametrize("mode", ["layman", "pro"])
def test_an_expired_session_leads_to_the_sign_in_page_and_back(tab, box, mode):
    box.device(1)
    t = tab(mode)
    box.expire_sessions()
    box.alert(1)
    _signed_out(t)
    assert "AA:BB:CC" not in t.page.evaluate("document.body.textContent").upper()
    assert t.page.evaluate("[state.alerts.length, state.devices.length]") == [0, 0]
    t.sign_in()
    assert t.shown_mode() == mode
    t.until(f"{FEED}.includes('Alert number 1')")


def test_the_stream_sends_nothing_after_the_session_ended(tab, box):
    t = tab("pro")
    t.page.evaluate(RECORD)
    box.expire_sessions()
    box.alert(5)
    _signed_out(t)
    assert [name for name, _ in t.page.evaluate("got")] == ["session.ended"]


def test_signing_out_in_one_tab_ends_the_other(tab, box):
    a, b = tab("pro"), tab()
    a.page.click("#signout")
    _signed_out(b)
    a.page.reload()
    a.page.wait_for_selector("#login-view:not([hidden])")


def test_signing_out_takes_everything_off_the_page(tab, box):
    box.device(1)
    box.alert(1, publish=False)
    t = tab("pro")
    t.page.click(".tab[data-tab=soc]")
    t.page.click("#soc-rows tr[data-alert-id]")
    t.page.click(".tab[data-tab=devices]")
    t.page.click("[data-device-id=dev-1]")
    t.page.wait_for_selector("#drawer-body >> text=Block this device")
    t.page.evaluate("signOut({ revoke: true })")
    t.page.wait_for_timeout(500)
    assert t.page.is_hidden("#device-drawer")
    assert t.page.is_hidden("#modal")
    left = t.page.evaluate("document.body.textContent + JSON.stringify([state.alerts, state.devices, soc.alerts, soc.overview])")
    assert [v for v in ("aa:bb:cc", "192.168.1.11", "203.0.113.9", "alert number 1", "sr-04") if v in left.lower()] == []


def test_a_reload_while_the_server_is_troubled_is_not_a_sign_out(tab, box):
    t = tab("pro")
    box.fail("/api/v1/auth/session", 503)
    t.page.reload()
    t.until("document.querySelector('#login-error').textContent.includes('Trying again')")
    box.heal()
    t.ready()
    assert t.shown_mode() == "pro"


# ── tabs that stay open ──────────────────────────────────────────


def test_another_tab_follows_the_mode(tab, box):
    a, b = tab("pro"), tab()
    box.alert(1)
    b.page.evaluate(RECORD)
    a.choose("layman")
    b.until("state.mode === 'layman'")
    assert "in another tab" in b.text("#toasts")
    box.alert(2)
    b.until(f"{FEED}.includes('Alert number 2')")
    b.until("got.some(([name]) => name === 'alert.new')")
    got = b.page.evaluate("got")
    change = ["session.mode", {"mode": "layman"}]
    assert change in got
    # The first alert was sent in the old mode and may arrive while this records: only what follows the change counts.
    after = got[got.index(change) + 1:]
    assert "Alert number 2" in str(after)
    assert "SR-04" not in str(after)
    assert "T1571" not in str(after)
    assert b.page.is_hidden(".tab[data-tab=soc]")


def test_a_tab_that_missed_the_change_learns_it_on_reconnecting(tab, box):
    a, b = tab("pro"), tab()
    b.page.evaluate("stream.close(); stream = null")
    a.choose("layman")
    a.until("state.mode === 'layman'")
    assert b.shown_mode() == "pro"
    b.page.evaluate("connectStream()")
    b.until("state.mode === 'layman'")


@pytest.mark.parametrize("mode", ["layman", "pro"])
def test_a_reload_keeps_session_and_mode(tab, box, mode):
    t = tab(mode)
    t.page.reload()
    t.ready()
    assert t.shown_mode() == box.mode() == mode


# ── repeated and late events ─────────────────────────────────────


def test_one_alert_sent_four_times_is_announced_once(tab, box):
    t = tab("pro")
    alert = box.alert(1)
    for _ in range(3):
        box.ctx.bus.publish("alert.new", alert.to_dict())
    t.until(f"{TOASTS}.includes('Alert number 1')")
    t.page.wait_for_timeout(500)
    assert "new serious alerts" not in t.text("#toasts")
    t.until(f"{FEED}.includes('Alert number 1')")
    assert t.page.locator("#alert-feed [data-alert-id], #alert-feed .alert-open").count() == 1
    assert t.page.evaluate("state.counts.last_24h.high") == 1


def test_a_paused_list_counts_an_alert_once(tab, box):
    t = tab("pro")
    t.page.click(".tab[data-tab=soc]")
    t.until("soc.loaded")
    t.page.click("#soc-pause")
    alert = box.alert(1)
    box.ctx.bus.publish("alert.new", alert.to_dict())
    t.until("soc.queued.length > 0")
    t.page.wait_for_timeout(300)
    assert t.text("#soc-queued") == "1 new while paused"


def test_older_events_do_not_undo_newer_ones(tab, box):
    t = tab("pro")
    alert = box.alert(1)
    old = alert.to_dict()
    counts = box.ctx.alert_summary()
    t.page.click(".tab[data-tab=soc]")
    t.page.click("#soc-rows tr[data-alert-id]")
    t.page.click("#soc-detail button:has-text('Acknowledge')")
    t.until("soc.selected.status === 'acknowledged'")
    box.ctx.bus.publish("alert.updated", old)
    box.ctx.bus.publish("alert.new", old)
    box.ctx.bus.publish("alert.summary", {**counts, "now": counts["now"] - 100, "last_24h": {**counts["last_24h"], "high": 0}})
    t.page.wait_for_timeout(1000)
    assert t.page.evaluate("[soc.selected.status, soc.alerts[0].status, state.counts.last_24h.high]") == [
        "acknowledged", "acknowledged", 1]
