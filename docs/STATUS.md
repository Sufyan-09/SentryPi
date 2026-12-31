# SentryPi: current status

This is the **one** status document for the repository. Per-feature status lives in the
feature table in [`../README.md`](../README.md#features-and-their-status); this page adds
what the table does not say, the open decisions, and the plan. Older status reports,
roadmaps and session hand-offs are in [`history/`](history/README.md) and are **not**
current.

Last checked: **2026-12-31**, branch of Stage 19, on top of pull request 43, version `0.2.0` (untagged).

## Verified now

How each line was checked is given in brackets. Re-run these after any change.

* **2310 tests pass** on Linux (Python 3.13 locally, 3.11 to 3.14 in CI) [`pytest`]. 80
  more run the real engines and are deselected by default: 27 `suricata`
  [`pytest -m suricata`], 26 `zeek` [`pytest -m zeek`] and 27 `snort` [`pytest -m snort`,
  after `deploy/snort/build-snort3.sh`].
* **Six devices on a real Linux bridge** are found, named, counted and followed through a lost
  link, with SentryPi listening passively. The same traffic heard on a hub and behind a learning
  switch is told apart. Needs root and is not run in CI
  [`sudo python -m pytest -m lab`].
* **Blocks work on a real kernel bridge** with the shipped ruleset and helper, inside network
  namespaces; never on a Raspberry Pi. Needs root and is not run in CI
  [`sudo unshare -n python -m pytest -m lab`].
* **Suricata 7 and 8** both pass the 27 tests on every CI run; 8 is the current release of OISF's packages there, and 8.0.3 by hand.
* **An engine runs with consent only.** CI installs Suricata 7 and 8, Snort 3 and Zeek with their setup scripts on a machine with systemd,
  and gives, withdraws and removes the consent [`.github/scripts/engine_guard_check.sh`]. Never tried in the laboratory or on a Raspberry Pi.
* **Versions can be activated and taken back** under a real systemd in a container
  ([`deployment/RELEASES.md`](deployment/RELEASES.md)); never in the laboratory or on a Raspberry Pi.
* **ruff and mypy are clean**, with zero findings allowed [`ruff check .`, `mypy src`, CI].
* **A clean install works**: `cryptography` is declared in `pyproject.toml` and pinned in
  `requirements.lock` [`pip install -r requirements.lock`, then `pytest`].
* **CI runs on every push to `main`, `development` and `muneeb_main`** and on every pull
  request. Every gate is strict: no `|| true`, no `continue-on-error`. The gates are listed in
  [`development/CI_CD.md`](development/CI_CD.md).
* **All 8 simulated attack scenarios** produce exactly their expected rules
  [`bash scripts/run_all_scenarios.sh`].
* **The headless scenario runner works from a fresh clone.** It used to crash with
  `unable to open database file` when `./data/` did not exist; it now creates it
  [`python -m sentrypi.sim.runner bulb_exfil` in an empty directory;
  `tests/unit/test_runner.py`].

## Gaps the feature table does not spell out

* **One person answers for everybody.** There are no accounts for co-owners and co-users. Consent, permissions and blocks carry the name of
  the account that was signed in, and that the others agreed is stated, not checked (OBS-19C-01, deferred).
* **The console is served by Flask's development server without TLS** (OBS-16D-05, deferred). Before use outside a laboratory it needs a production
  server and TLS; `deployment/CADDY.md` describes a proxy in front of it. Until then keep it on 127.0.0.1 or a separate management network.

* **Nothing has ever run on a Raspberry Pi.** Every hardware claim is a plan, not a result
  ([`testing/HARDWARE_VALIDATION_PLAN.md`](testing/HARDWARE_VALIDATION_PLAN.md)).
* **Devices are identified passively, and some cannot be.** The `real` HAL reads names and
  services from the DHCP, mDNS and SSDP packets it captures, and roles from traffic (gateway,
  video, printing, MQTT). It asks nobody. A device that announces nothing and does nothing
  distinctive stays `unknown`, which is normal for virtual machines: their network cards name
  only the hypervisor. The full manufacturer list is used when the Debian package `ieee-data`
  is installed. The `capture` extra installs `zeroconf`, but no code uses it.
* **Passive placement sees only what reaches its interface.** With
  `SENTRYPI_TOPOLOGY=passive` SentryPi listens on `SENTRYPI_CAPTURE_INTERFACE` (a mirror port
  or a shared segment). On an ordinary switch port that is broadcasts and its own traffic
  only, and the console warns after about ten minutes. It cannot block there, and refuses to
  pretend to. How much it does *not* hear cannot be measured. See
  [`architecture/CAPTURE_AND_TIME.md`](architecture/CAPTURE_AND_TIME.md).
* **The report's detection limits are untested on real traffic.** All 21 report rules exist
  with its thresholds, and some are low for a busy laptop: more than 20 addresses in 5
  minutes (SR-09) or 30 names in 10 minutes (SR-32) can be ordinary browsing. Each hit also
  keeps that period out of the device's learned baseline (FR-14), so such devices may
  take long to train. Tune after the first days on a Pi.
* **Live capture speed is measured on a development machine, not on a Pi.** There it analysed
  100,000 packets a second of mixed traffic without loss, over a real Linux bridge. A flood
  of new connections costs more, because each is examined: 10,000 a second without loss,
  while at 40,000 most were dropped. Dropped packets are counted in `capture.dropped`
  (`GET /api/v1/capture`), logged once a minute and shown in the System tab.
* **IPv6 traffic is counted, not analysed.** Live capture reads IPv4 and ARP. The console shows
  how many IPv6 packets went by; no rule looks at them.
* **Report rule 16 counts refused connections only.** Attempts that get no answer at all are
  not counted as failed.
* **Libraries with no runtime caller:** OTA updates only. Threat-intel lookups (alert
  enrichment, off until a provider key is set), backup and restore (dashboard, API and a
  daily backup), and operator-approved Nmap scans (device drawer) are wired in. The nightly
  vulnerability scan, the daily blocklist refresh and the daily backup run from the tick
  (on by default only when `env=prod`).
* **Tool adapters were checked against real tool output** in PR #21 and fixed where they
  failed (Snort 3, Zeek, Pi-hole/AdGuard, Suricata). Suricata, Zeek and Snort 3 are each
  tested against the real binary on every pull request (CI jobs `suricata`, `zeek`,
  `snort`; `tests/integration/test_*_real.py`), but not yet on a Pi or live traffic. Details and evidence: [`architecture/TOOL_INTEGRATION_AUDIT.md`](architecture/TOOL_INTEGRATION_AUDIT.md).
* **IDS integrations only read logs.** Snort 3, Suricata and Zeek must be installed and run
  as their own services. SentryPi tails their JSON output (`SENTRYPI_*_ENABLED=1`).
* **Log followers resume where they stopped.** Snort, Suricata, Zeek and Pi-hole followers
  save their place in the database, so alerts written while SentryPi was stopped are read
  once, and the last lines of a log renamed by rotation are read before the new file. Two
  limits remain: after more than 24 hours down they start at the end (no flood of stale
  alerts), and a rotation that moves the file to another directory (Zeek's archive) or
  truncates it in place (`copytruncate`) can still lose lines written after the last poll.

## Open decisions

These need the project supervisor. They block the work listed next to them.

| Decision | Options | Blocks |
|---|---|---|
| Primary IDS | **Decided 2026-12-20: Suricata** (signatures); Zeek records traffic; Snort 3 optional. Replaces the 2026-12-15 Snort decision. See the [audit](architecture/TOOL_INTEGRATION_AUDIT.md#primary-ids-decision) | SOC alert pipeline, rule management, dashboards |
| Frontend stack | Keep the vanilla JS dashboard, or port to Next.js as the FYP report specifies | Any large UI work |

## Plan

1. **CI green.** Done (PR #17).
2. **Repository structure.** Done (PR #19): this page, `docs/history/`, removal of `archive/`.
3. **Tools integration.** In progress (PR #21): Snort 3 chosen and set up, adapters fixed
   against real tool output. Still to do: run Snort 3 on the Pi alongside SentryPi.
4. **QA automation.** Mostly done: CI runs ruff, mypy, the 8 scenarios, the real Snort 3
   tests (Snort built from pinned sources, cached), and a browser test that covers login,
   alerts, acknowledging, the device drawer, a two-step block, the audit log and the SOC
   tab. Suricata and Zeek also run for real in CI (since 2026-12-20).
5. **SOC features.** Started: the SOC tab (live alerts, timeline, filters, evidence, rule
   catalogue) and a defined detection rule set of 23 Snort 3 signatures and 32 behaviour
   rules, each with a kind and MITRE techniques ([`architecture/SOC.md`](architecture/SOC.md)).
   Since then: response actions (isolate device, block address), Snort sensor health
   (process, installed rules, community ruleset), classification of community/Suricata/Zeek
   alerts, one-step `deploy/snort/setup-snort.sh`. 2026-12-20: Suricata replaces Snort as the
   signature engine (Snort optional), Zeek records traffic (network activity view and
   network evidence beside each alert), the MITRE ATT&CK library (Enterprise + ICS) with a
   coverage matrix, and a simulated feed of recorded real Suricata alerts and Zeek logs on
   mock hardware. Still to do: run Suricata and Zeek on the Pi and tune on live traffic.
   Later (not started): AI-assisted triage and report generation.

## Where things are

| Path | What it holds |
|---|---|
| `src/sentrypi/` | The application: `app.py` (entry point), `context.py` (wires every service and the tick loop), `api/`, `core/`, `hal/` (`mock`, `lab`, `real`), `services/` (one package per capability), `sim/`, `storage/`, `web/static/` (dashboard) |
| `tests/unit/`, `tests/integration/` | pytest suites |
| `config/` | Hardware profiles, static rules, MITRE map, Snort examples |
| `deploy/` | Installer, systemd units, nftables ruleset, root helper |
| `scripts/` | Scenario runner, docs link check, reference-doc generator, browser smoke test, netns lab |
| `docs/` | Current documentation ([index](README.md)); `docs/history/` for superseded reports |
