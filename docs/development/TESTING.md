# Testing guide

## Running the tests

```bash
pip install -e ".[dev,ml]"
pytest                                   # whole suite (583 tests, about a minute)
pytest tests/unit/test_rules.py -q       # one module
pytest -k suricata                       # by keyword
pytest --cov=sentrypi --cov-report=term-missing   # with coverage (CI floor: 78%)
bash scripts/run_all_scenarios.sh        # scenario regression
```

Tests never touch the real network, firewall or DNS. Every network-facing component
runs against the mock HAL, fixtures or recorded HTTP responses (`tests/conftest.py`
provides `settings`, `db`, `repos`, `clock`, `hal` and a `mock_http` session).

## What is covered where

| Area | Tests |
|---|---|
| HTTP API end to end | `integration/test_api.py` (23): auth lifecycle, T-AU-01/04, idle timeout, rate limit, Layman filtering, onboarding consent, remediation flow, CSRF/origin. `integration/test_sse_ticket.py` (9). `integration/test_static_assets.py` (22): every asset served, CSP intact, nothing loaded from another origin |
| Detection | `unit/test_rules.py` (69), `unit/test_anomaly.py` (20), `integration/test_pipeline.py` (6), `unit/test_timezone.py` (13) |
| IDS and log adapters | `unit/test_snort_adapter.py` (21), `integration/test_snort_ingest.py` (4), `unit/test_suricata_adapter.py` (10, real EVE records), `unit/test_zeek_adapter.py` (10), `unit/test_dns_security.py` (10) |
| Discovery and scanning | `unit/test_discovery.py` (32), `unit/test_vulnscan.py` (28), `unit/test_nmap_adapter.py` (30, consent gate and LAN-only) |
| Remediation, bridge, privilege split | `unit/test_remediation.py` (30), `unit/test_bridge.py` (13), `unit/test_helper.py` (20: AF_UNIX helper, SO_PEERCRED), `unit/test_hal_and_boundary.py` (27: HAL protocols, "no `subprocess` outside `hal/`", nftables form) |
| Storage and backup | `unit/test_storage.py` (6), `unit/test_cache.py` (18), `unit/test_backup.py` (25: encryption, tamper detection, restore) |
| Everything else | settings/IDs (31), notify and feeds (31), LLM (32), onboarding (12), OTA (6), health (6), threat intel (8), lab runner (6), scenario runner (2), reference-doc drift (3) |

## Scenario regression

`scripts/run_all_scenarios.sh` replays the eight built-in scenarios in simulated time and
asserts that each fires exactly its expected rule set. The two silent scenarios
(`quiet_home`, `fragile_medical`) must fire nothing, and the fragile device must never be
scanned.

The harness pins `Settings.timezone = "UTC"` and a fixed start instant, so results do not
depend on the machine's timezone. **Never edit a scenario's inputs, or loosen its expected
rules, to make a run pass.** Find out why the engine's behaviour changed.

## Platform notes

* **Windows** skips exactly four Linux-only tests: the netns lab bundle and three AF_UNIX
  or SO_PEERCRED helper tests. CI enforces that skip budget.
* **Markers:** `lab` needs root and network namespaces; `pi` needs Raspberry Pi hardware.
  Both are deselected by default, and **no test carries them yet**. Hardware validation is
  a manual plan: [`../testing/HARDWARE_VALIDATION_PLAN.md`](../testing/HARDWARE_VALIDATION_PLAN.md).
* **`snort`** marks `tests/integration/test_snort_real.py`, which runs the real Snort 3 binary
  on a generated pcap with `config/snort/sentrypi.lua` and the SentryPi rules. Deselected
  by default; the CI job `snort` builds Snort (cached) and runs it with no skips allowed.
  Locally, run it after `deploy/snort/build-snort3.sh` with `pytest -m snort` (set
  `SENTRYPI_SNORT_ETC` if Snort was installed under another prefix).
* **The dashboard** is checked by:
  * the static-asset and auth-contract tests;
  * `node --check app.js`;
  * a **real-browser smoke test**, `scripts/e2e_dashboard_smoke.py` (headless Chrome through
    Playwright; CI job `e2e`). It covers login, the forced password change, live alerts,
    Layman hiding and Pro showing rule IDs, map markers, and sign-out surviving a reload.
    Any console error, failed request or CSP violation fails it. Run it locally with
    `pip install playwright` and a Chrome or Chromium binary.

  * the **browser tests**, `tests/browser/` (`pytest -m browser`, same CI job, no skips allowed):
    both dashboards against a real server on the loopback interface, with server faults, broken
    connections, expired sessions, several tabs, and desktop and phone screens. Playwright and
    Chrome (`CHROME_PATH`) are needed; without them the tests are deselected by default.

  The API tests authenticate with bearer tokens, which are exempt from CSRF. That is why
  they could not catch the dashboard's cookie/CSRF breakage that the browser test found.

## Writing tests

* Use the fixtures in `tests/conftest.py`. Use a `FrozenClock` instead of `sleep`. Pass
  `tz=` explicitly for anything that depends on the time of day.
* Fixtures for external tools must use the tool's real output schema. For example,
  Suricata EVE records are keyed by `event_type`; a fixture that does not match it is how
  a broken adapter once passed review.
* A regression test should fail on the old code. Say so in its docstring.
* Do not lower `COVERAGE_FLOOR`, skip a failing test without a stated reason, or weaken an
  assertion to make a run pass.
