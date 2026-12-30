"""DEF-12B2-01: the page shows the mode that the server has confirmed, and says when a change failed."""

from __future__ import annotations

import pytest

MODE = "/api/v1/settings/mode"
IDLE = "!document.querySelector('.mode-toggle [aria-busy]')"
OTHER = {"pro": "layman", "layman": "pro"}
NAMES = {"pro": "Professional", "layman": "Home"}


def _still(t, box, mode):
    """The page, its buttons and the server agree on ``mode``."""
    t.until(IDLE)
    assert (t.shown_mode(), box.mode(), t.page.evaluate("state.mode")) == (mode, mode, mode)
    assert t.text(".mode-toggle .active") == NAMES[mode]
    assert t.page.get_attribute(f".mode-toggle [data-mode={mode}]", "aria-pressed") == "true"
    assert t.page.is_visible(".tab[data-tab=soc]") is (mode == "pro")


def test_both_directions(tab, box):
    t = tab("layman")
    for mode in ("pro", "layman", "pro"):
        t.choose(mode)
        t.until(f"state.mode === '{mode}'")
        _still(t, box, mode)
        assert "not changed" not in t.text("#toasts")


@pytest.mark.parametrize("mode", ["layman", "pro"])
@pytest.mark.parametrize("status", [400, 403, 429, 500, 502, 503, 504, "drop"])
def test_a_refused_change_is_not_shown_as_done(tab, box, mode, status):
    t = tab(mode)
    box.fail(MODE, status, method="POST")
    t.choose(OTHER[mode])
    t.until("document.querySelector('#toasts').textContent.includes('was not changed')")
    assert f"You are still in {NAMES[mode]} mode" in t.text("#toasts")
    _still(t, box, mode)
    box.heal()  # and it works without a reload once the server does
    t.choose(OTHER[mode])
    t.until(f"state.mode === '{OTHER[mode]}'")
    _still(t, box, OTHER[mode])


def test_nothing_is_claimed_while_the_answer_is_open(tab, box):
    t = tab("pro")
    box.fail(MODE, None, method="POST", delay=1.5)
    t.choose("layman")
    t.until("document.querySelector('[data-mode=layman]').getAttribute('aria-busy') === 'true'")
    assert t.shown_mode() == "pro"
    assert t.text(".mode-toggle .active") == "Professional"
    t.until("state.mode === 'layman'")
    _still(t, box, "layman")


def test_the_server_is_gone(tab, box):
    t = tab("pro")
    box.stop()
    t.choose("layman")
    t.until("document.querySelector('#toasts').textContent.includes('was not changed')")
    assert "could not be reached" in t.text("#toasts")
    assert t.shown_mode() == "pro"
    box.start()
    t.until("streamLive", timeout=20000)
    _still(t, box, "pro")


def test_no_answer_in_time(tab, box):
    t = tab("pro")
    box.fail(MODE, 503, method="POST", delay=11)
    t.choose("layman")
    t.until("document.querySelector('#toasts').textContent.includes('was not changed')", timeout=15000)
    assert "did not answer in time" in t.text("#toasts")
    _still(t, box, "pro")


def test_the_change_was_made_but_the_answer_got_lost(tab, box):
    """The page asks what the session has now, instead of guessing either way."""
    t = tab("pro")
    box.lose_answer(MODE)
    t.choose("layman")
    t.until("state.mode === 'layman'")
    _still(t, box, "layman")
    assert "not changed" not in t.text("#toasts")


def test_the_session_ended_before_the_click(tab, box):
    t = tab("pro")
    box.expire_sessions()
    t.choose("layman")
    t.page.wait_for_selector("#login-view:not([hidden])")
    assert "Sign in again" in t.text("#login-error")
    assert box.mode() == "pro"
    t.sign_in()
    _still(t, box, "pro")


def test_quick_clicks_end_at_the_last_one(tab, box):
    t = tab("layman")
    box.fail(MODE, None, method="POST", delay=0.3)
    for mode in ("pro", "layman", "pro", "layman", "pro"):
        t.choose(mode)
    t.until(f"state.mode === 'pro' && {IDLE}")
    _still(t, box, "pro")
    assert box.requests[f"POST {MODE}"] <= 2, "one request at a time, and only the last choice after it"


def test_two_tabs_changing_at_once_agree_in_the_end(tab, box):
    a, b = tab("layman"), tab()
    a.page.evaluate("setMode('pro')")
    b.page.evaluate("setMode('pro').then(() => setMode('layman'))")
    b.page.wait_for_timeout(1500)
    a.page.wait_for_timeout(500)
    assert a.shown_mode() == b.shown_mode() == box.mode()


def test_another_tab_chooses_while_a_change_is_under_way(tab, box):
    """The answer to this tab's change is older than the other tab's choice."""
    t = tab("layman")
    t.page.evaluate("""() => { const real = window.fetch; window.fetch = async (path, options) => {
        const answer = await real(path, options);
        if (path === '/api/v1/settings/mode') await new Promise((done) => setTimeout(done, 1500));
        return answer; }; }""")
    t.choose("pro")
    t.page.wait_for_timeout(600)
    box.ctx.settings_repo.set(f"session_mode:{box.session_id}", "layman")
    box.ctx.bus.publish("session.changed", {})
    t.page.wait_for_timeout(2500)
    _still(t, box, "layman")


def test_a_reload_after_a_failed_change_shows_the_same_mode(tab, box):
    t = tab("pro")
    box.fail(MODE, 503, method="POST")
    t.choose("layman")
    t.until("document.querySelector('#toasts').textContent.includes('was not changed')")
    t.page.reload()
    t.ready()
    _still(t, box, "pro")


def test_an_answer_for_the_old_mode_is_dropped(tab, box):
    """A slow Professional answer must not bring technical data into Home."""
    box.device(1)
    box.alert(1, publish=False)
    t = tab("pro")
    box.fail("/api/v1/alerts", None, delay=1.5, times=1)
    t.page.evaluate("void refreshAlerts().catch(() => {})")
    t.page.wait_for_timeout(200)
    t.choose("layman")
    t.until("state.mode === 'layman'")
    t.page.wait_for_timeout(2500)
    assert "SR-04" not in t.page.evaluate("JSON.stringify(state.alerts)")
    assert "Alert number 1" in t.text("#alert-feed")
