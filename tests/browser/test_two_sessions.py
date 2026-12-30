"""OBS-16C-02: the mode belongs to a session. Two browsers of one user, each with several tabs."""

from __future__ import annotations

import pytest

FEED = "document.querySelector('#alert-feed').textContent"
RECORD = """() => { window.got = []; for (const name of ['alert.new', 'session.mode', 'session.ended'])
    stream.addEventListener(name, (e) => got.push([name, JSON.parse(e.data)])); }"""
PAGE = "document.body.innerHTML + JSON.stringify([state.alerts, state.devices, soc.alerts, soc.overview])"
TECHNICAL = ("aa:bb:cc", "192.168.1.11", "203.0.113.9", "sr-04", "t1571")


def _technical(t):
    page = t.page.evaluate(PAGE).lower()
    return [word for word in TECHNICAL if word in page]


def _get(t, path):
    return t.page.evaluate("(path) => fetch(path).then(async (r) => [r.status, await r.text()])", path)


def test_two_browsers_of_one_user_choose_for_themselves(tab, other_tab, box):
    box.device(1)
    home, professional = tab("layman"), other_tab("pro")
    assert home.session_id() != professional.session_id()
    for t in (home, professional):
        t.page.evaluate(RECORD)
    box.alert(1)
    for t in (home, professional):
        t.until(f"{FEED}.includes('Alert number 1')")
        t.until("got.length")
    assert (home.shown_mode(), professional.shown_mode()) == ("layman", "pro")

    # the event streams, the answers and the pages differ by session
    assert "SR-04" in str(professional.page.evaluate("got"))
    assert [w for w in ("SR-04", "T1571", "203.0.113.9") if w in str(home.page.evaluate("got"))] == []
    assert _get(professional, "/api/v1/soc/overview")[0] == 200
    assert _get(home, "/api/v1/soc/overview")[0] == 403
    assert "SR-04" in _get(professional, "/api/v1/alerts")[1]
    assert "SR-04" not in _get(home, "/api/v1/alerts")[1]
    assert _technical(home) == []


def test_a_change_reaches_the_tabs_of_its_session_and_no_other(tab, other_tab, box):
    a1, a2, b1, b2 = tab("pro"), tab(), other_tab("pro"), other_tab()
    for t in (b1, b2):
        t.page.evaluate(RECORD)
    a1.choose("layman")
    for t in (a1, a2):
        t.until("state.mode === 'layman'")
    assert "in another tab" in a2.text("#toasts")
    box.alert(1)
    for t in (b1, b2):
        t.until("got.some(([name]) => name === 'alert.new')")
        assert "session.mode" not in str(t.page.evaluate("got"))
        assert t.shown_mode() == "pro"
    assert box.mode(a1.session_id()) == "layman"
    assert box.mode(b1.session_id()) == "pro"
    for t in (a1, a2, b1, b2):
        before = t.shown_mode()
        t.page.reload()
        t.ready()
        assert t.shown_mode() == before


@pytest.mark.parametrize("mode", ["layman", "pro"])
def test_signing_out_of_one_browser_leaves_the_other(tab, other_tab, box, mode):
    a, b = tab("pro"), other_tab(mode)
    a.page.click("#signout")
    a.page.wait_for_selector("#login-view:not([hidden])")
    box.alert(1)
    b.until(f"{FEED}.includes('Alert number 1')")
    assert b.shown_mode() == mode
    a.sign_in()  # signed out on purpose: a new start, not the mode of the other browser or of before
    assert a.shown_mode() == "layman"
    assert b.shown_mode() == mode


def test_an_expired_browser_goes_on_in_its_own_mode(tab, other_tab, box):
    a, b = tab("pro"), other_tab("layman")
    box.expire_sessions()
    box.ctx.bus.publish("session.changed", {})
    for t in (a, b):
        t.page.wait_for_selector("#login-view:not([hidden])", timeout=12000)
        assert _technical(t) == []
    assert _get(a, "/api/v1/alerts")[0] == 401
    b.sign_in()
    a.sign_in()
    assert (a.shown_mode(), b.shown_mode()) == ("pro", "layman")


def test_a_tab_of_a_replaced_session_takes_over_the_new_one(tab, box):
    """One browser has one cookie. After a new sign-in in it, an older tab must not stay behind."""
    box.device(1)
    box.alert(1, publish=False)
    old = tab("pro")
    first = old.session_id()
    old.page.evaluate(RECORD)
    status = old.page.evaluate("""() => fetch('/api/v1/auth/login', { method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'admin', password: 'Browser-Password-12345' }) }).then((r) => r.status)""")
    assert status == 200
    old.until("got.some(([name]) => name === 'session.ended')")
    old.until("streamLive", timeout=20000)
    assert box.ctx.sessions.get(first)["revoked"]
    assert old.session_id() != first
    assert old.shown_mode() == box.mode() == "pro"
    old.choose("layman")
    old.until("state.mode === 'layman'")
    old.page.wait_for_timeout(500)
    assert _technical(old) == []


def test_a_slow_answer_for_professional_does_not_reach_home_in_another_tab(tab, other_tab, box):
    box.device(1)
    box.alert(1, publish=False)
    a, b, other = tab("pro"), tab(), other_tab("pro")
    box.fail("/api/v1/alerts", None, delay=1.5, times=1)
    b.page.evaluate("void refreshAlerts().catch(() => {})")
    b.page.wait_for_timeout(200)
    a.choose("layman")
    b.until("state.mode === 'layman'")
    b.page.wait_for_timeout(2500)
    for t in (a, b):
        assert _technical(t) == []
    assert "sr-04" in _technical(other)
