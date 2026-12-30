#!/usr/bin/env python3
"""Real-browser smoke test of the dashboard (headless Chrome via Playwright).

Starts a mock appliance replaying ``bulb_exfil`` on a free port, then drives the actual
UI as a user would:

0. the landing page draws its scene, follows the scroll and leads to the console;
1. the login screen renders, and the seeded password is accepted;
2. the forced first-login password change appears (T-AU-01) and works;
3. the main view loads, live alerts arrive in the feed and change the severity counts
   without a reload; three tabs opened side by side stay correct within the rate limit,
   and a hidden one releases its event stream;
4. Home (Layman) mode shows no rule IDs; Professional mode shows them (T-UI-02);
5. monitoring consent is recorded; an alert can be acknowledged, another resolved
   (it leaves the open list), and another dismissed with a 24-hour mute, which then
   shows in the System tab and can be lifted;
6. a device opens in the drawer and the owner renames it and marks it fragile;
   a block request does nothing until confirmed
   (cancel executes nothing), and a confirmed block is executed and shown in the
   activity log with a verified audit chain;
7. the SOC tab appears only in Professional mode and shows live alerts, an alert's
   evidence and the detection rules; the System tab shows live diagnostics;
   the network map draws countries on the world outline (simulated on mock hardware);
8. no JavaScript error, failed request, or CSP violation occurs throughout.

A wrong password is refused first, so the login error path is covered too.

Usage:  python scripts/e2e_dashboard_smoke.py [--chrome /usr/bin/google-chrome] [--screenshot out.png]

Needs ``pip install playwright`` and a Chrome or Chromium binary. Playwright's bundled
browser is not required when ``--chrome`` (or a system Chrome) is available.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SEED = "Seed-Password-12345"
NEW = "Rotated-Password-67890"
RULE_ID = re.compile(r"\bSR-\d{2}\b")


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_healthy(url: str, timeout: float = 60) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2) as resp:  # noqa: S310 - loopback only
                if resp.status == 200:
                    return
        except OSError:
            time.sleep(0.5)
    raise SystemExit(f"appliance did not become healthy at {url}")


def find_chrome(explicit: str | None) -> str | None:
    for candidate in (explicit, "google-chrome", "chromium", "chromium-browser"):
        if candidate and (path := shutil.which(candidate) or (candidate if Path(candidate).exists() else None)):
            return path
    return None


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--chrome")
    parser.add_argument("--screenshot", type=Path)
    args = parser.parse_args()

    from playwright.sync_api import expect, sync_playwright

    port = free_port()
    base = f"http://127.0.0.1:{port}"
    tmp = tempfile.mkdtemp(prefix="sentrypi-e2e-")
    env = {**os.environ, "SENTRYPI_DATA_DIR": tmp, "SENTRYPI_DB_PATH": str(Path(tmp) / "e2e.db"),
           "SENTRYPI_HAL": "mock", "SENTRYPI_CACHE_BACKEND": "memory", "SENTRYPI_LLM_MODE": "template",
           "SENTRYPI_CONFIG_DIR": str(ROOT / "config"), "PYTHONPATH": str(ROOT / "src")}
    server = subprocess.Popen(
        [sys.executable, "-m", "sentrypi.app", "--scenario", "bulb_exfil", "--password", SEED,
         "--port", str(port), "--host", "127.0.0.1", "--speed", "600"],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    problems: list[str] = []
    try:
        wait_healthy(f"{base}/api/v1/health")
        chrome = find_chrome(args.chrome)
        with sync_playwright() as pw:
            browser = pw.chromium.launch(executable_path=chrome, headless=True) if chrome else pw.chromium.launch()
            context = browser.new_context(viewport={"width": 1366, "height": 900})
            page = context.new_page()
            # The first page load probes GET /api/v1/auth/session without a cookie; that
            # 401 is the expected "not signed in" answer, so only it is tolerated.
            expected_401 = {f"{base}/api/v1/auth/session"}
            seen_401: set[str] = set()
            # A port scan of a scan-sensitive device is refused with 409 on purpose.
            unexpected_409: list[str] = []

            def on_response(r) -> None:
                if r.status == 401:
                    seen_401.add(r.url)
                if r.status == 409 and not r.url.endswith("/portscan"):
                    unexpected_409.append(r.url)
                if r.status >= 500:
                    problems.append(f"HTTP {r.status}: {r.url}")

            def on_console(m) -> None:
                if m.type != "error":
                    return
                if "status of 401" in m.text and seen_401 <= expected_401:
                    return
                if "status of 409" in m.text and not unexpected_409:
                    return
                problems.append(f"console: {m.text}")

            page.on("console", on_console)
            page.on("pageerror", lambda e: problems.append(f"page error: {e}"))
            def on_failed(r) -> None:
                # Closing the EventSource (sign-out, reload) aborts the stream request.
                if r.url.endswith("/api/v1/events/stream") and "ERR_ABORTED" in (r.failure or ""):
                    return
                problems.append(f"request failed: {r.url} {r.failure}")

            page.on("requestfailed", on_failed)
            page.on("response", on_response)

            print("==> landing page: the scene renders and the scroll moves it; it leads to the console")
            page.goto(base + "/")
            expect(page.locator("h1")).to_be_visible()
            expect(page.locator("html.scene-ready")).to_have_count(1, timeout=30_000)
            page.evaluate("window.scrollTo(0, document.querySelector('.stage').offsetHeight * 0.22)")
            expect(page.locator(".beat[data-beat='1'] h2")).to_be_visible(timeout=15_000)
            expect(page.locator(".beat.hero")).to_be_hidden()
            page.evaluate("window.scrollTo(0, 0)")
            page.locator(".nav a.button").click()
            page.wait_for_url(base + "/console")

            print("==> login screen; a wrong password is refused")
            expect(page.locator("#login-view")).to_be_visible()
            expect(page.locator("#app")).to_be_hidden()
            expected_401.add(f"{base}/api/v1/auth/login")
            page.fill("#login-form input[name=password]", "not-the-password")
            page.click("#login-form button[type=submit]")
            expect(page.locator("#login-error")).to_be_visible(timeout=10_000)
            expect(page.locator("#app")).to_be_hidden()
            page.fill("#login-form input[name=password]", SEED)
            page.click("#login-form button[type=submit]")

            print("==> forced password change (T-AU-01)")
            expect(page.locator("#password-view")).to_be_visible(timeout=10_000)
            page.fill("#password-form input[name=current]", SEED)
            page.fill("#password-form input[name=new]", NEW)
            page.click("#password-form button[type=submit]")

            print("==> dashboard and live alerts")
            expect(page.locator("#app")).to_be_visible(timeout=10_000)
            expect(page.locator("#alert-feed > li[data-alert-id]").first).to_be_visible(timeout=60_000)
            expect(page.locator("#dial .dial-mark").first).to_be_attached(timeout=15_000)

            def show_all_alerts() -> None:
                """The feed lists a few alerts and folds the rest behind a button."""
                more = page.locator("#feed-more")
                if more.is_visible() and "more" in more.inner_text():
                    more.click()

            print("==> a new alert changes the severity counts without a reload")
            # Before the fix the counts were only read at page load, so they stayed put.
            counts_js = """() => Object.fromEntries([...document.querySelectorAll('#severity-counts .count')].map(
                (e) => [e.className.match(/sev-(\\w+)/)[1], Number(e.querySelector('b').textContent)]))"""
            before = page.evaluate(counts_js)
            page.evaluate("window.sameDocument = true")
            page.wait_for_function(
                f"(before) => JSON.stringify(({counts_js})()) !== before",
                arg=json.dumps(before, separators=(",", ":")), timeout=90_000)
            for _ in range(20):  # alerts keep arriving, so allow the page a moment to catch up
                shown = page.evaluate(counts_js)
                summary = page.request.get(f"{base}/api/v1/alerts/summary").json()["last_24h"]
                if shown == summary:
                    break
                page.wait_for_timeout(3000)
            else:
                problems.append(f"overview counts {shown} differ from the API's {summary}")
            if not page.evaluate("window.sameDocument === true"):
                problems.append("the page reloaded while waiting for a live alert")

            print("==> three open tabs all follow the alerts within the API's rate limit")
            refused: list[str] = []
            context.on("response", lambda r: refused.append(r.url) if r.status == 429 else None)
            others = [context.new_page() for _ in range(2)]
            for other in others:
                other.on("pageerror", lambda e: problems.append(f"page error in a second tab: {e}"))
                other.goto(base + "/console")
                expect(other.locator("#app")).to_be_visible(timeout=15_000)
            page.wait_for_timeout(20_000)
            for other in [page, *others]:
                for _ in range(10):
                    shown = other.evaluate(counts_js)
                    summary = page.request.get(f"{base}/api/v1/alerts/summary").json()["last_24h"]
                    if shown == summary:
                        break
                    other.wait_for_timeout(1500)
                else:
                    problems.append(f"with three tabs open, one shows {shown} and the API {summary}")
            if refused:
                problems.append(f"the API refused {len(refused)} requests of three tabs: {sorted(set(refused))}")

            print("==> a hidden tab lets go of its event stream and catches up when it is shown")
            hidden = others[0]
            hide_js = """(hide) => {
                Object.defineProperty(document, 'hidden', { value: hide, configurable: true });
                document.dispatchEvent(new Event('visibilitychange'));
            }"""
            hidden.evaluate(hide_js, True)
            hidden.wait_for_function("() => stream === null", timeout=15_000)
            hidden.evaluate(hide_js, False)
            hidden.wait_for_function("() => stream !== null && streamLive", timeout=15_000)
            for other in others:
                other.close()

            print("==> Home (Layman) mode hides rule IDs (T-UI-02)")
            page.click(".mode-toggle button[data-mode=layman]")
            page.wait_for_timeout(1500)
            show_all_alerts()
            layman_text = page.locator("#alert-feed").inner_text()
            if RULE_ID.search(layman_text):
                problems.append(f"rule ID visible in Layman mode: {RULE_ID.search(layman_text)[0]}")

            print("==> Professional mode shows rule IDs")
            page.click(".mode-toggle button[data-mode=pro]")
            page.wait_for_timeout(1500)
            show_all_alerts()
            page.wait_for_function(
                "() => /\\bSR-\\d{2}\\b/.test(document.querySelector('#alert-feed').innerText)",
                timeout=15_000,
            )

            print("==> monitoring consent is recorded")
            banner = page.locator("#consent-banner")
            if banner.is_visible():
                expect(banner.get_by_role("button")).to_be_disabled()
                banner.get_by_role("checkbox").check()
                banner.get_by_role("button").click()
                expect(banner).to_be_hidden(timeout=10_000)

            print("==> an alert can be acknowledged")
            ack = page.locator("#alert-feed button", has_text="Acknowledge").first
            expect(ack).to_be_visible(timeout=15_000)
            with page.expect_response(lambda r: r.url.endswith("/acknowledge")) as ack_response:
                ack.click()
            if ack_response.value.status != 200:
                problems.append(f"acknowledge returned HTTP {ack_response.value.status}")
            expect(page.locator("#alert-feed", has_text="acknowledged")).to_be_visible(timeout=10_000)

            print("==> an alert can be resolved and leaves the open list")
            # Track the alert by id: new alerts keep arriving while the scenario runs.
            target = page.locator("#alert-feed > li[data-alert-id]").filter(
                has=page.locator("button", has_text="Resolve")).first
            alert_id = target.get_attribute("data-alert-id")
            # Click through the id, not `target` again: `.first` is re-evaluated on every use,
            # so an alert arriving in between made the click resolve a different alert.
            by_id = page.locator(f'#alert-feed > li[data-alert-id="{alert_id}"]')
            with page.expect_response(lambda r: r.url.endswith("/status")) as resolved:
                by_id.locator("button", has_text="Resolve").click()
            if resolved.value.status != 200:
                problems.append(f"resolve returned HTTP {resolved.value.status} {resolved.value.text()}")
            expect(page.locator(f'#alert-feed > li[data-alert-id="{alert_id}"]')).to_have_count(
                0, timeout=10_000)
            page.select_option("#alert-filter", "all")
            page.wait_for_timeout(1000)
            show_all_alerts()
            expect(page.locator("#alert-feed", has_text="resolved")).to_be_visible(timeout=10_000)
            page.select_option("#alert-filter", "open")

            print("==> an alert can be dismissed with a 24-hour mute, and the mute lifted")
            page.locator("#alert-feed button", has_text="Dismiss").first.click()
            expect(page.locator("#modal")).to_be_visible(timeout=10_000)
            page.select_option("#modal-body select[name=mute]", "24")
            page.fill("#modal-body input[name=note]", "e2e test")
            with page.expect_response(lambda r: r.url.endswith("/status")) as dismissed:
                page.click("#modal-confirm")
            if dismissed.value.status != 200 or not dismissed.value.json().get("mute"):
                problems.append(f"dismiss with mute failed: HTTP {dismissed.value.status} {dismissed.value.text()}")
            expect(page.locator("#modal")).to_be_hidden(timeout=10_000)
            page.click(".tab[data-tab=system]")
            unmute = page.locator("#mutes-list button", has_text="Unmute")
            expect(unmute).to_have_count(1, timeout=10_000)
            unmute.click()
            expect(page.locator("#mutes-list", has_text="Nothing is muted")).to_be_visible(timeout=10_000)
            page.click(".tab[data-tab=overview]")

            print("==> device drawer; a block does nothing until confirmed")
            page.click(".tab[data-tab=devices]")
            # Pick a scan-sensitive device: the list order changes as simulated devices join.
            card = page.locator("#device-grid .device-card", has_text="never scanned").first
            expect(card).to_be_visible(timeout=15_000)
            card.click()
            expect(page.locator("#device-drawer")).to_be_visible(timeout=10_000)

            print("==> a port scan of a scan-sensitive device is refused, with the reason")
            page.click("#drawer-body button:has-text('Check open ports')")
            expect(page.locator("#scan-status")).to_contain_text("will not be scanned", timeout=10_000)
            expect(page.locator("#modal")).to_be_hidden()

            print("==> the owner renames the device and marks it fragile")
            page.fill("#drawer-body input[name=name]", "E2E renamed")
            page.check("#drawer-body input[name=fragile]")
            with page.expect_response(
                lambda r: r.request.method == "PATCH" and "/api/v1/devices/" in r.url
            ) as edited:
                page.click("#drawer-body button[type=submit]")
            if edited.value.status != 200:
                problems.append(f"device edit returned HTTP {edited.value.status} {edited.value.text()}")
            expect(page.locator("#drawer-title")).to_have_text("E2E renamed", timeout=10_000)
            expect(page.locator("#drawer-body input[name=fragile]")).to_be_checked()

            block = page.locator("#drawer-body button", has_text="Block this device")
            block.click()
            expect(page.locator("#modal")).to_be_visible(timeout=10_000)
            page.click("#modal-cancel")
            expect(page.locator("#modal")).to_be_hidden()
            # The request itself is audited ("requested"); nothing may be executed.
            history = page.request.get(f"{base}/api/v1/remediation/history?limit=20").json()
            if any(e.get("action") == "block_mac" and e.get("status") == "executed" for e in history):
                problems.append("a cancelled block was executed")

            print("==> a confirmed block is applied and audited")
            block.click()
            expect(page.locator("#modal")).to_be_visible(timeout=10_000)
            with page.expect_response(lambda r: r.url.endswith("/remediation/confirm")) as confirm:
                page.click("#modal-confirm")
            if confirm.value.status != 200 or not confirm.value.json().get("ok"):
                problems.append(f"confirmed block failed: HTTP {confirm.value.status} {confirm.value.text()}")
            expect(page.locator("#modal")).to_be_hidden(timeout=10_000)
            page.keyboard.press("Escape")
            if page.locator("#device-drawer").is_visible():
                page.click("#drawer-backdrop", force=True)
            page.click(".tab[data-tab=audit]")
            expect(page.locator("#audit-rows tr", has_text="block_mac").filter(has_text="executed")
                   ).to_be_visible(timeout=10_000)
            expect(page.locator("#audit-integrity")).to_contain_text("chain verified", timeout=10_000)

            print("==> SOC tab: only in Professional mode; live alerts, detail, rule catalogue, ATT&CK, network")
            page.click(".tab[data-tab=soc]")
            expect(page.locator("#soc-kpis .soc-kpi")).to_have_count(6, timeout=10_000)
            expect(page.locator("#soc-rows tr[data-alert-id]").first).to_be_visible(timeout=15_000)
            page.locator("#soc-rows tr[data-alert-id]").first.click()
            expect(page.locator("#soc-detail h3", has_text=re.compile(r"^Evidence$"))).to_be_visible(timeout=5_000)
            expect(page.locator("#soc-detail h3", has_text="Network evidence (Zeek)")).to_be_visible(timeout=5_000)
            page.click("[data-soc-view=rules]")
            page.select_option("#soc-rule-engine", "signature")
            expect(page.locator("#soc-rule-rows tr").first).to_contain_text("1:1000", timeout=5_000)
            # The simulated Suricata feed fills the SOC on mock hardware.
            page.click("[data-soc-view=trends]")
            expect(page.locator("#soc-sensors")).to_contain_text("simulated", timeout=10_000)
            page.click("[data-soc-view=attack]")
            expect(page.locator("#soc-attack-matrix .soc-tech").first).to_be_visible(timeout=10_000)
            page.locator("#soc-attack-matrix .soc-tech", has_text="Brute Force").first.click()
            expect(page.locator("#soc-attack-detail")).to_contain_text("Mitigations", timeout=5_000)
            # Zeek's replayed traffic fills the network activity view, and it searches.
            page.click("[data-soc-view=network]")
            expect(page.locator("#soc-network-rows tr").first).to_be_visible(timeout=10_000)
            page.select_option("#soc-network-filters select[name=kind]", "dns")
            expect(page.locator("#soc-network-rows tr").first).to_contain_text("DNS", timeout=5_000)
            page.click(".mode-toggle button[data-mode=layman]")
            expect(page.locator(".tab[data-tab=soc]")).to_be_hidden()
            expect(page.locator(".tab-panel[data-panel=overview]")).to_have_class(re.compile(r"\bactive\b"))
            page.click(".mode-toggle button[data-mode=pro]")

            print("==> System tab shows diagnostics")
            page.click(".tab[data-tab=system]")
            page.wait_for_function(
                "() => document.querySelector('#diagnostics').textContent.trim().startsWith('{')",
                timeout=10_000,
            )
            expect(page.locator("#capture-dl")).to_contain_text("simulated traffic", timeout=10_000)
            expect(page.locator("#hal-pill")).to_have_text("simulated data")

            print("==> a backup is taken, checked and restored")
            with page.expect_response(lambda r: r.url.endswith("/api/v1/backups") and r.request.method == "POST") as made:
                page.click("#backup-now")
            if made.value.status != 201:
                problems.append(f"backup returned HTTP {made.value.status} {made.value.text()}")
            backups = page.locator("#backups-list li[data-backup-id]")
            expect(backups).to_have_count(1, timeout=10_000)
            expect(page.locator("#backup-note")).to_contain_text("not encrypted")
            with page.expect_response(lambda r: r.url.endswith("/verify")) as checked:
                backups.first.locator("button", has_text="Check").click()
            if not checked.value.json().get("ok"):
                problems.append(f"backup check failed: {checked.value.text()}")
            backups.first.locator("button", has_text="Restore").click()
            expect(page.locator("#modal")).to_be_visible(timeout=10_000)
            page.fill("#modal-body input[name=password]", NEW)
            with page.expect_response(lambda r: r.url.endswith("/restore")) as restored:
                page.click("#modal-confirm")
            if restored.value.status != 200:
                problems.append(f"restore returned HTTP {restored.value.status} {restored.value.text()}")
            expect(page.locator("#modal")).to_be_hidden(timeout=10_000)
            # The restore took a safety backup of the state it replaced.
            page.click(".tab[data-tab=overview]")
            page.click(".tab[data-tab=system]")
            expect(backups).to_have_count(2, timeout=10_000)

            print("==> traffic map markers are positioned (no CSP-blocked inline style)")
            page.click(".tab[data-tab=overview]") if page.locator(".tab[data-tab=overview]").count() else None
            expect(page.locator("#map img.world")).to_have_count(1, timeout=10_000)
            markers = page.locator("#map .marker")
            expect(markers.first).to_be_visible(timeout=20_000)
            if not (markers.first.evaluate("e => e.style.left") or "").endswith("%"):
                problems.append("traffic map marker has no position")
            expect(page.locator("#map-note")).to_contain_text("Simulated locations", timeout=10_000)

            if args.screenshot:
                page.screenshot(path=str(args.screenshot), full_page=False)
                print(f"==> screenshot: {args.screenshot}")

            print("==> sign-out revokes the session (reload stays signed out)")
            page.click("#signout")
            expect(page.locator("#login-view")).to_be_visible(timeout=10_000)
            page.wait_for_timeout(500)
            page.reload()
            expect(page.locator("#login-view")).to_be_visible(timeout=10_000)
            expect(page.locator("#app")).to_be_hidden()
            seen_401.discard(f"{base}/api/v1/auth/session")

            browser.close()
    finally:
        server.terminate()
        try:
            server.wait(timeout=10)
        except subprocess.TimeoutExpired:
            server.kill()
        shutil.rmtree(tmp, ignore_errors=True)

    for problem in problems:
        print(f"FAIL {problem}")
    if problems:
        return 1
    print("==> dashboard browser smoke test passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
