# SentryPi — Implementation Status vs §07 Master Plan

**Purpose.** The §07 Master Implementation Plan (`07_MASTER_IMPLEMENTATION_PLAN.md`) defines
36 modules (MOD-001…036), 13 phases (P00–P12) and 12 milestones (MS-0…MS-11), and states its
own §26 status vocabulary. This document maps that plan onto **what is actually in this
repository**, module by module, with the artifact and the command that produced each claim.

**Method.** Every status below was derived by inspecting the working tree and running the
test suite — not from the plan, and not from memory of earlier sessions. Where a plan
requirement could not be checked on this machine it is reported as such, never as passing.

**Baseline.** Measured 2026-10-18 on the development laptop (Windows, Git Bash,
Python 3.14.2 venv at `.venv/`; the plan's target is 3.11). Re-run to reproduce:

```bash
.venv/Scripts/python.exe -m pytest -q                 # 418 passed, 4 skipped in ~65 s
.venv/Scripts/python.exe -m pytest --collect-only -q  # 422 tests collected
bash scripts/run_all_scenarios.sh                     # all 8 scenarios as expected
.venv/Scripts/python.exe -m pytest -q --cov=src/sentrypi --cov-report=term   # 79 %
.venv/Scripts/python.exe -m ruff check .              # 5 findings (baseline in ci.yml is 5)
.venv/Scripts/python.exe -m mypy src                  # 2 errors on Windows, 0 on Linux (baseline 2)
```

---

## 1. Ground truth (measured, not estimated)

| Metric | Value | How measured |
|---|---|---|
| Python source | **11,669 lines across 62 files** under `src/sentrypi/` | `find src -name '*.py' \| xargs wc -l` |
| Test code | **4,385 lines across 20 test files** + `tests/conftest.py` (185) | `wc -l` |
| Web UI | 4 static entries, ~46 KB (`app.js` 31,796 B, `icons.svg` 6,613 B, `index.html` 8,297 B, `css/`) | `ls -la src/sentrypi/web/static` |
| Tests | **418 passed, 4 skipped** (422 collected) | `pytest -q -rs` |
| Coverage | **79 % overall**; `core/` **92 %**; `services/` **85 %**; `storage/` **91 %**; `api/` **80 %**; `hal/` **54 %**; `services/onboarding/` **97 %**; `hal/lab/` **0 %**; `services/ota/` **62 %**; `hal/real/` **26 %** | `--cov=src/sentrypi --cov-report=term`, `coverage report --include='src\sentrypi\<pkg>\*'` |
| Skipped tests | 4, all platform-gated: 1 netns lab (Linux only), 2 AF_UNIX sockets, 1 `SO_PEERCRED` | `pytest -rs` |
| Git state | **4 commits** on `ci/github-actions`; the working tree holds the uncommitted fix pass | `git log --oneline`, `git status --short` |
| Public CLI | 42 HTTP handlers in `api/routes.py`; scenario CLI is `python -m sentrypi.sim.runner <name>` (requires `PYTHONPATH=src`; the package is not pip-installed in this venv) | `grep -c '@(get\|post\|put\|patch\|delete)'` |

**Linters now run.** `ruff 0.17.0` and `mypy 2.4.0` are installed in `.venv` and are the
versions CI pins, so the local counts and the CI ratchet counts agree. The plan's P00 exit
command is still not *green* — `ruff format --check` would rewrite ~50 files and the ratchet
baselines are non-zero on purpose — but it is now **measured** rather than unrunnable.

---

## 2. Status legend

The plan's §26 vocabulary, used verbatim: **Planned · Ready · In Progress · Implemented ·
Tests Failed · Tests Passed · Awaiting Integration · Integrated · Hardware Validation
Pending · Hardware Validated · Blocked · Complete**.

Two honest adjustments for a repo that is not yet committed or CI-checked:

- **Integrated** is used where the module participates in a passing integration test on
  this machine (`tests/integration/`, or a green unit suite exercising the real, non-stubbed
  code path). Because gating conditions G8 (CI green) and, for some modules, G2/G3 cannot be
  met yet, modules stop one step short of the plan's **Tests Passed**.
- **Δ** marks a module that works but **deviates from a constraint the plan or the source
  documents mandate**. Deviations are collected in §6.2 — they need a decision, not a fix.

---

## 3. Module tracker

| Module | Status | Evidence in this repo | Gaps / Δ |
|---|---|---|---|
| MOD-001 Repository foundation | **Implemented** | `pyproject.toml` (markers + `addopts` with `-m 'not lab and not pi'`), `.gitignore`, `.env.example`, `README.md`, full tree | `docs/` holds **only** `BRAINSTORM.md` — **docs 01–07 are absent**, so MS-0's condition fails. No `requirements.lock`. No `tests/unit/test_smoke.py`. Nothing committed |
| MOD-002 CI baseline | **Integrated** | `.github/workflows/ci.yml` (hygiene, nftables `-c` check, lint ratchets, 5-cell test matrix, package smoke) and `release.yml`; `docs/CI_CD.md` documents the design | Cannot be *observed* green from this laptop — every claim rests on the local commands above |
| MOD-003 Configuration | **Integrated** | `settings.py` (81 %), `config/hardware.dev.yaml`, `config/hardware.pi5.yaml`; T-CF-01 present | — |
| MOD-004 Core primitives | **Integrated** | `core/models.py` (92 %), `core/events.py` (88 %), `core/ids.py` (100 %); `core/` total **92 %** ≥ Phase-1's 90 % | **Δ** no `core/logging.py`, no `core/repositories.py`, no `storage/fakes.py`; the clock is `clock.py` at package root, not `core/clock.py`. In-memory repo fakes do not exist — tests run against real SQLite |
| MOD-005 HAL + mocks | **Integrated** | `hal/interfaces.py` declares **all six** protocols (`PacketSource`, `BridgeController`, `SystemHealth`, `Watchdog`, `DeviceIdentity`, `AccessPointController`); mock drivers 90 %/81 %; import guard holds — `scapy` appears **only** in `hal/real/drivers.py` | — |
| MOD-006 Scenario simulator | **Integrated** | `sim/scenarios.py` (420 lines) + `sim/runner.py`; **all 8 scenarios** behave as specified (see §1 command) | **Δ** scenarios are Python data, not `data/scenarios/*.yaml`; no `faults.py`/`timescale.py`; determinism is tested at the generator level (`test_traffic_is_deterministic_for_a_given_seed`), **not** as the plan's byte-identical golden-file replay |
| MOD-007 Netns lab | **Blocked** | `hal/lab/__init__.py` exists (228 lines) | **0 % coverage**; `scripts/lab/{up.sh,down.sh,gen_dns_burst.py}` **absent**; the one lab test is skipped off Linux. Needs one Linux run — **SPK-03 unanswered** |
| MOD-008 Static rules engine | **Integrated** | **SR-01…SR-21 all present** in `config/static_rules.yaml`; `engine.py` 89 %; parametrised boundary table keyed by rule id with a "no unknown technique" assertion | **Δ** config lives at `config/static_rules.yaml`, not `config/rules/static_rules.yaml` |
| MOD-009 Alert pipeline | **Integrated** | `alerts/pipeline.py`, `alerts/mitre.py`; T-MT-01 present; every rule's technique resolves against `config/mitre_map.yaml` (asserted) | — |
| MOD-010 Capture + metrics | **Implemented** | `capture/aggregator.py` (286 lines, 64 %) | No `meta.py`/`eve.py` split; **SPK-02 never run** (Suricata-vs-Scapy decision unmade) |
| MOD-011 Discovery | **Integrated** | `discovery/registry.py` 93 %; T-DS-01…04, T-DS-06 | **Δ** no `data/oui/` — vendor labelling has no real OUI source; `oid`/grace/fragile logic is in one file rather than the plan's seven |
| MOD-012 Bridge manager | **Hardware Validation Pending** | `bridge/manager.py` 90 %; T-BR-01/02/03 pass against the mock; `deploy/nftables/sentrypi.nft` drafted; helper allow-list is a fixed verb table (`nft.apply`, `nft.list`, `nft.block_mac`, `nft.unblock_mac`, `nft.block_ip`, `nft.unblock_ip`, `nft.rate_limit`, `nft.unrate_limit`, …) | Real kernel/NIC behaviour unexercised — all state changes are mock-only |
| MOD-013 Storage | **Integrated** | `storage/migrations/001_initial.sql`; **append-only audit enforced by SQL triggers** (`remediation_log_no_update` / `_no_delete`, FR-22); `repos.py` 92 % | **Δ** Redis is not required: `storage/cache.py` implements a Redis backend **with an in-process fallback** chosen at runtime (`auto`). `tests/unit/test_cache.py` asserts both backends agree on TTL, FIFO order and key listing; deliberate, but it is a documented-stack deviation |
| MOD-014 Anomaly + guard | **Integrated** | `anomaly/model.py` 93 %, `service.py` 84 %; T-AI-01/04/06; contamination guard and deterministic pure backend tested | T-AI-02/03/05 behaviours not present as literal IDs |
| MOD-015 GeoIP + feeds | **Integrated** | `feeds/manager.py` 87 %; T-GE-01/02 | T-GE-03 not present as a literal ID |
| MOD-016 Vuln scanner + CVE cache | **Integrated** | `vulnscan/scanner.py` 91 %; T-VS-01/02/03/06 | T-VS-04/05 not present as literal IDs |
| MOD-017 Auth | **Integrated** | `api/auth.py` 85 %; T-AU-01/04 pass through a real Flask app | T-AU-02/03/05–08 not present as literal IDs; **OQ-05 idle timeout is implemented and does work** (observed live: sessions 401 after idle) |
| MOD-018 REST + Socket.IO + OpenAPI | **Implemented** | `api/routes.py` (41 handlers, 80 %), `api/events.py`, `app.py`; `tests/integration/test_api.py` drives the real app. Socket.IO now authenticates the handshake and filters per session mode, like SSE | **`docs/openapi.yaml` does not exist**, so **DEC-08 (OpenAPI is the contract) is unmet** and the frontend was written against the live API, not a generated client |
| MOD-019 LLM + templates | **Integrated** | `llm/templates.py` 88 %, `llm/worker.py` 86 %; T-LL-01/04 | T-LL-02/03 not present as literal IDs; llama-cpp mode never run against a real GGUF |
| MOD-020 Remediation | **Integrated** | `remediation/service.py` 88 %; T-RM-01/05/06; request→confirm is the only path to `block_*` | DNS-block correctly excluded (**DEC-10**); T-RM-02/03/04 not literal. Real actuation is Hardware Validation Pending |
| MOD-021 Notifications | **Integrated** | `notify/ntfy.py` 91 %; **ntfy + WhatsApp Business Cloud both implemented** with ntfy fallback; T-NT-01…04 | WhatsApp never exercised against the live API |
| MOD-022 Onboarding software | **Implemented** | `onboarding/service.py` **97 %** (`tests/unit/test_onboarding.py`: consent gate, AP start/stop, forward-only step order); T-OB-01 (consent gate) also passes in `test_api.py` | The API keeps its **own** consent/completed flags in `settings_repo` and does not call this service, so the wizard's step machine is still not the code path the UI drives; `scripts/sentrypi-init.sh` and `docs/ca-guides/*` **absent** |
| MOD-023 Frontend foundation | **Integrated Δ** | `web/static/` — 3 files, no build step, no Node | **Δ major:** no `frontend/`, no Next.js, no Tailwind, no Vitest/Playwright. See §6.2 |
| MOD-024 Dashboard + alert feed | **Integrated Δ** | Live dashboard: env/HAL pills, alert feed, device grid, counts, verification queue, vitals, consent banner, warnings, map. Browser-verified last session incl. Pro/Layman toggle, drawer, remediation modal | **Δ** same stack deviation; T-UI-05/06 not present as literal IDs |
| MOD-025 Chart + map | **Implemented Δ** | `renderMap()` in `app.js`: markers sized by outbound bytes, legend states coordinates are illustrative and no address leaves the network | No Chart.js/Leaflet, no per-device Pro-only breakdown test |
| MOD-026 Devices / remediation / onboarding UI | **Implemented Δ** | Device drawer, confirm modal (`#modal` + `Cancel`/`Confirm`), consent gate — all verified live in a browser | No e2e suite; T-UI IDs not literal |
| MOD-027 Modes / settings / help | **Integrated Δ** | Pro/Layman toggle with server-side stripping confirmed (rule IDs, MITRE, MAC/IP absent in Home mode); T-UI-02 covered by `test_api.py` | T-UI-01/03 not literal |
| MOD-028 Resilience + a11y + e2e | **Planned** | offline/toast plumbing exists in `app.js` | **No axe-core, no Playwright, no automated a11y or resilience suite** |
| MOD-029 Integration checkpoints | **Implemented** | `tests/integration/test_pipeline.py` + `test_api.py` pass; scenario replay covers the pipeline end to end | **`docs/test-reports/` absent** — IC-1…IC-6 are not recorded as the plan requires |
| MOD-030 Hardening suite | **Planned** | — | No `tests/system/{security,reliability,perf}`; `pip-audit` never run; `services/` coverage is now **85 %**, past the plan's 80 % bar, but no dedicated hardening suite exists |
| MOD-031 OTA + signed release | **Integrated** (code) / **Planned** (pipeline) | `ota/updater.py` (297 lines, **62 %**); `tests/unit/test_ota.py` covers the digest sidecar, the unsigned release rejection and the digest mismatch | `scripts/release/*` **absent**; `release.yml` existing but no tag ever produced |
| MOD-032 Real HAL drivers | **Hardware Validation Pending** | `hal/real/drivers.py` (554 lines) incl. `PrivilegedHelperClient`; `deploy/sentrypi_helper.py` (root, allow-list, `SO_PEERCRED` peer check, no shell) | **26 % coverage**; never executed on a Pi |
| MOD-033 System health | **Integrated** | `health/monitor.py` (81 %); T-HL-01 | T-HL-02/03/04 not literal |
| MOD-034 Pi packaging | **Hardware Validation Pending** | `deploy/install.sh` (idempotent, creates the unprivileged user, generates the secret, enables units), 2 systemd units, final nftables ruleset | `systemd-analyze verify` / a clean-VM install cannot be run on Windows; **C-9 (TLS termination) is still open** — `deploy/README.md` contains no TLS/step-ca decision; DEC-02 (bypass) and DEC-03 (disk key) unmade |
| MOD-035 Hardware validation | **Planned** | — | No `docs/hardware-results.md`; HIL-01…14 never run; **no Pi in the loop** |
| MOD-036 Release docs | **Planned** | — | No `docs/{INSTALL,RECOVERY,MAINTENANCE,LIMITATIONS}.md`, no `CHANGELOG.md` |

---

## 4. Phase status

| Phase | Status | Basis |
|---|---|---|
| P00 Repository baseline | **Partial** | Tree, `pyproject.toml`, `.gitignore`, `.env.example`, README, CI workflows and runnable ruff/mypy exist. **Still fails P00 exit**: the lint gate is a non-zero ratchet (not zero findings), `docs/` lacks 01–07, `docs/spikes.md` absent, and no green CI run has been observed |
| P01 Core interfaces | **Partial→met** | `core/` 92 % ≥ 90 %; frozen clock works; models validate. Repository protocols + in-memory fakes absent (Δ) |
| P02 HAL + simulation | **Partial** | HAL contract passes for mock; import guard holds; 8 scenarios consistent. Fails exit: lab driver 0 %, determinism not golden-file, `up.sh`/`down.sh` absent |
| P03 Core business logic | **Met (VS-1)** | All 8 scenarios produce the specified alerts, including the two that must be silent; T-SR table green; bridge rollback tested in mock. *Note the plan's literal VS-1 command does not exist — the working form is `PYTHONPATH=src python -m sentrypi.sim.runner bulb_exfil`* |
| P04 Persistence + data | **Partial** | Schema applies, WAL, append-only triggers, CVE cache, feeds, anomaly all tested. False/incomplete: T-ST-04 / T-VS-05 not literal; no kill-9 integrity scenario |
| P05 Backend API | **Met (MVP)** | 42 endpoints; auth, remediation two-phase, notifications, LLM templates all green; MVP slice of §10.3 is therefore **reachable**, with the caveat that the UI is non-conforming (§6.2) |
| P06 Frontend | **Met in behaviour, not in stack Δ** | Dashboard verified live in a browser; but no Next.js static export, no component tests, no Lighthouse/axe run |
| P07 Integration | **Partial** | IC-1…IC-4 behaviours verifiable and partly covered by tests; IC-5 needs Linux; IC-6 failure injection not built; no `docs/test-reports/` |
| P08 Testing + hardening | **Not started** | §6.1 |
| P09 Release pipeline | **Not started** | Code only |
| P10 Pi preparation | **Partial** | Real drivers + packaging written; VM verification impossible here; three decisions open |
| P11 Physical validation | **Not started** | No hardware |
| P12 Release + docs | **Not started** | — |

---

## 5. Milestone status

| MS | Status | Blocking condition |
|---|---|---|
| MS-0 Docs reconciled | **Not met** | docs 01–07 not in the repo; C-1…C-9 have no recorded resolution; DEC owners/dates unset |
| MS-1 Repo ready (`v0.0.1`) | **Not met** | CI exists and the linters run, but no tag and no green CI run has been observed. Core-coverage half of the exit **is** met |
| MS-2 HAL + simulation (`v0.1.0`) | **Not met** | Lab scripts absent (SPK-03/04 unanswered); determinism not golden-file |
| MS-3 First workflow (`v0.2.0`) | **Met in substance** | Scenario replay emits the expected alerts for `bulb_exfil`; no tag exists |
| MS-4 Backend + data (`v0.3.0`) | **Met in substance** | Real repos + auth + 401s on protected routes verified; no tag; openapi.yaml missing |
| MS-5 MVP UI (`v0.4.0`) | **Met in substance** | Dashboard workflow demonstrated in a browser last session; stack deviates from the report's Next.js mandate |
| MS-6 Integrated (`v0.5.0`) | **Not met** | IC-5 (lab) and IC-6 (failure injection) missing; no test reports; DEC-01 open |
| MS-7 Laptop regression (`v0.6.0`) | **Not met** | No hardening suite (`services/` is at 85 %, so the coverage half of the exit is met) |
| MS-8 Release pipeline (`v0.7.0-rc1`) | **Not met** | No release workflow or scripts |
| MS-9 Pi software (`v0.8.0`) | **Not met** | Needs hardware; DEC-02/03, OQ-04, C-9 open |
| MS-10 Physical validation (`v0.9.0`) | **Not met** | No hardware |
| MS-11 Release `v1.0.0` | **Not met** | — |

Nothing here is tagged; the repo has a single commit and no branches.

---

## 6. Gap list

### 6.1 Process and artifact gaps (each is small, none is blocked)

1. **CI has not been seen run** (MOD-002). The workflows exist (`ci.yml`, `release.yml`) and the
   ratchet baselines are lowered to the measured counts, but no green run has been observed, so
   every "Integrated" below still rests on the local commands in §1.
2. **`docs/` is missing the source documents.** MS-0 requires 01–07 present. Only
   `BRAINSTORM.md` exists, so the plan, the requirements register and the traceability matrix
   cannot be read from the repo — every future prompt generated per §12 would have nothing to
   cite.
3. **No `prompts/` tree.** The §12/§13 prompt system has never been instantiated; there is no
   `P{PP}-MOD-{nnn}-{slug}.md` for any of the 36 modules.
4. **No `requirements.lock`.** The plan's dependency policy (§8) wants `pip-compile` output
   committed for reproducible appliance rebuilds.
5. **No tagged milestones and no commits.** `main` is at `Initial commit`; all 11k lines are
   untracked. Everything below is therefore not protected by git, and "branch/PR/CI" columns
   of the §26 tracker are all empty.
6. **`docs/test-reports/` and `docs/spikes.md` absent** — SPK-01…04 have no recorded outcome.
7. **0 %-covered module**: `hal/lab/` (the legacy M20 lab path, Linux/netns only).
   `services/onboarding/` is now **97 %**, `services/ota/` **62 %** (`tests/unit/test_ota.py`)
   and `hal/real/` **26 %**. The lab path and the real drivers still need one Linux/Pi run.
8. **NFR-03 has zero references** anywhere in `src/`, `tests/`, `config/` or `README.md`
   (FR-01…FR-30 and the other nine NFRs are all referenced). This is a real traceability hole
   independent of code quality — the requirement is simply not spoken to.
9. **Test IDs used as literals** are a subset of the plan's: present are T-AI-01/04/06,
   T-AU-01/04, T-BR-01…03, T-CF-01, T-DS-01…04/06, T-GE-01/02, T-HL-01, T-LL-01/04, T-MT-01,
   T-NT-01…04, T-OB-01, T-RM-01/05/06, T-SR-01/21 (the whole table is parametrised by
   `SR_IDS = [f"SR-{i:02d}" for i in range(1, 22)]`), T-ST-03, T-UI-02/06, T-VS-01…03/06.
   Several behaviours are likely covered under different names — do not read absence here as
   a missing feature, read it as an **unverified mapping**.

### 6.2 Deviations from the plan/documents that need a decision (Δ)

**These are not defects. Each is a place where the built system is defensible and the plan
says otherwise — so the plan or the implementation must give way, explicitly.**

1. **Frontend stack (largest Δ).** The plan's §15 keeps **Next.js static export** because the
   FYP-1 report mandates it ("a simpler framework would contradict the source"). What exists
   is a ~49 KB dependency-free vanilla JS dashboard served straight from Flask. It works, has
   no build step, no Node on the Pi and no dependency drift — and it contradicts the report.
   Either the report's mandate is waived by the supervisor, or MOD-023–028 have to be rebuilt
   in Next.js. **This is the one item I would not decide unilaterally.**
2. **Redis is optional** (`storage/cache.py` auto-degrades to in-process). The plan/D-02 names
   SQLite(WAL) **+ Redis**. The in-process fallback is well argued in-code, but it means the
   shipped-on-Pi configuration and the laptop-tested configuration are not the same.
3. **No in-memory repository fakes** (DEC-05 assumed them for P03). Tests exercise real SQLite
   instead. Consequence: SQLite is now on the critical path of every unit test.
4. **Layout drift** from the doc-05 tree the plan calls canonical: `config/static_rules.yaml`
   rather than `config/rules/`; scenarios as Python data rather than `data/scenarios/*.yaml`;
   one `discovery/registry.py` rather than seven modules; `clock.py` at package root.
5. **`python -m sentrypi.sim.run` does not exist** (the plan's VS-1 command). The working
   equivalent is `PYTHONPATH=src python -m sentrypi.sim.runner <scenario>`. The package is also
   not `pip install -e .`-installed in the venv, so `sentrypi` is only importable through
   pytest's rootdir handling or an explicit `PYTHONPATH`.

### 6.3 Cannot be verified on this machine (reported, not assumed passing)

- A **green CI run** — `ruff`/`mypy` now run locally (5 findings / 2 errors against baselines of 5/2), but the workflow itself has only ever been run on this laptop.
- Kernel reality: bridge creation, `nft` load, `suricata -T`, AF_PACKET capture, netns lab.
  The 4 skipped tests exist precisely for this.
- `systemd-analyze verify`, clean-VM installer run.
- Anything claiming throughput, thermals, USB/NIC behaviour, AP mode, LUKS, power-loss or
  ARM64 performance. Per the plan §20, the word "simulated" applies to all of these.

---

## 7. Decisions the plan already flags as gating, still open

| ID | Question | State |
|---|---|---|
| DEC-01 / OQ-01 | Modem↔router placement hides LAN devices behind NAT | **Open**; SPK-04 (lab evidence) never run |
| DEC-02 / OQ-02 | No bypass when the Pi is off/crashed | **Open**; not mentioned in `deploy/` |
| DEC-03 / OQ-03 | LUKS key vs unattended boot | **Open** |
| OQ-04 | Management-interface hardware | **Open** |
| C-9 | HTTPS termination | **Open**; no TLS or step-ca decision anywhere in `deploy/` |
| DEC-08 | OpenAPI document as the contract | **Unmet**; `docs/openapi.yaml` absent |
| SPK-01/02/03/04 | eventlet viability, Suricata-vs-Scapy, bridge/nft support, NAT blindness | **None recorded** (`docs/spikes.md` absent) |

---

## 8. What this document does not claim

- **Not hardware validated.** No module reaches Hardware Validated; MOD-012, 020, 032, 034 are
  Hardware Validation Pending by construction.
- **Not committed.** The fix pass that produced these numbers is still uncommitted, so no
  status here is protected or reproducible from a clean clone.
- **Not CI-verified.** Every "Integrated" above rests on a green local `pytest` run on
  Windows/Python 3.14, not on the plan's Linux matrix.
- **Not a claim of plan conformance.** Per §3–§4, roughly a third of the plan's modules are
  Implemented-but-not-gated, several are Planned, and the frontend is a documented deviation.
