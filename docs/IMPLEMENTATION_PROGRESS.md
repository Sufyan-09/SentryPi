# SentryPi — Implementation Progress

**Date:** 2026-12-04  
**Repository:** `C:\Users\User\Documents\GitHub\SentryPi`  
**Branch:** `main`  
**Latest commit:** `bdb975d` (working tree has uncommitted changes)  
**Remote:** `https://github.com/Sufyan-09/SentryPi.git`  
**Commit blocker:** `.git/objects` is read-only; Git cannot create objects or commits.  
All Phase 0 changes are **uncommitted** (17 modified/new files listed below).

## Phase 0 — Truth, safety, and core correctness (P0) — COMPLETE (code-wise)

All acceptance criteria implemented and verified. Phase 0 is genuinely ready for closure **once Git write access is restored and the changes are committed**.

### Fixes completed (all verified)

| # | Fix | D-ID | Files | Verification |
|---|---|---|---|---|
| 1 | Layman mode strips device metadata (mac/ip/hostname/vendor/model/services); `device_id` kept as routing handle | D-01 | `src/sentrypi/api/routes.py`, `tests/integration/test_api.py` | Direct probe: Layman device → only `device_id`; test asserts sensitive fields absent |
| 2 | `device_new` fires on first TRAFFIC sighting for non-reviewed devices; announcements enrich only | D-02 | `src/sentrypi/services/discovery/registry.py`, `src/sentrypi/context.py`, `tests/unit/test_discovery.py` | `new_device_3am` fires `SR-05`; `quiet_home` stays 0; 32 discovery tests pass |
| 3 | `new_device_3am` clock anchored to 03:00 local | D-02 | `src/sentrypi/sim/scenarios.py`, `scripts/run_all_scenarios.sh` | `SR-21` time-box now meaningful |
| 4 | `SR-12` C2 fan-out detectable (mock external IPs switched to globally-routable `200.0.0.x`/`200.0.1.x`) | D-03 | `src/sentrypi/hal/mock/generator.py` | `sum recent distinct_contacts: 4051 > 500`; `SR-12` fires |
| 5 | Household devices marked `known=True` in all scenarios except new_device_3am's stranger | D-02 | `src/sentrypi/sim/scenarios.py` | `quiet_home=0`, `bulb_exfil=SR-01/SR-17`, `fragile_medical=0` |
| 6 | Exact rule-set scenario assertions replace count-only oracle | D-04 | `scripts/run_all_scenarios.sh` | All 8 scenarios assert exact expected rule sets; pass |
| 7 | Anomaly `build_model("sklearn")` eagerly validates sklearn availability | D-05 | `src/sentrypi/services/anomaly/model.py` | 20/20 anomaly tests pass; missing sklearn → clear ImportError |
| 8 | ntfy topic uses random secret (not predictable hostname hash); persisted in settings | D-12 | `src/sentrypi/services/notify/ntfy.py`, `src/sentrypi/settings.py`, `tests/unit/test_notify_and_feeds.py` | 31/31 notify tests pass; topic secret never transmitted |
| 9 | Dependency lockfile `requirements.lock`; pip-audit + SBOM CI job; no known vulnerabilities | D-14 | `requirements.lock`, `.github/workflows/ci.yml`, `.github/scripts/sbom_fallback.py` | pip-audit: 0 vulnerabilities; bandit: 0 High (3 Medium/13 Low pre-existing false positives) |

### Test results (executed, not claimed)

| Check | Result |
|---|---|
| Full suite `pytest -q -p no:cacheprovider` | **426 passed, 5 skipped, 0 failed, 0 errors** (88.73s) |
| `ruff check` on all changed Python files | All checks passed |
| pip-audit against `requirements.lock` | No known vulnerabilities |
| bandit on `src/sentrypi` | 0 High; 3 Medium (B608 false positives — identifiers whitelist-validated); 13 Low (pre-existing) |
| Scenario replay (all 8, exact rules) | All pass: `quiet_home=0`, `bulb_exfil={SR-01,SR-17}`, `c2_beacon_fanout={SR-09,SR-12,SR-18}`, `new_device_3am={SR-05,SR-08,SR-09,SR-12}`, etc. |
| pytest version | Upgraded 8.4.2 → 9.0.3 (fixes CVE-2025-71176 found by pip-audit); removed unused `pytest-asyncio` conflict |

### Modified/new files (all uncommitted)

**Modified (10):**
- `src/sentrypi/api/routes.py`
- `src/sentrypi/services/discovery/registry.py`
- `src/sentrypi/context.py`
- `src/sentrypi/sim/scenarios.py`
- `src/sentrypi/hal/mock/generator.py`
- `src/sentrypi/services/anomaly/model.py`
- `src/sentrypi/services/notify/ntfy.py`
- `src/sentrypi/settings.py`
- `tests/unit/test_discovery.py`
- `tests/unit/test_notify_and_feeds.py`
- `tests/integration/test_api.py`
- `scripts/run_all_scenarios.sh`
- `README.md`
- `docs/STATUS.md`

**New (4):**
- `requirements.lock`
- `.github/workflows/ci.yml` (modified — security job added)
- `.github/scripts/sbom_fallback.py`
- `docs/REPOSITORY_AUDIT.md` (pre-existing new doc)
- `docs/OPEN_SOURCE_TOOL_ASSESSMENT.md` (pre-existing new doc)
- `docs/IMPLEMENTATION_ROADMAP.md` (pre-existing new doc)
- `docs/IMPLEMENTATION_PROGRESS.md` (this file)
- `docs/SESSION_HANDOFF.md` (pre-existing new doc)

## Remaining work

| Item | Phase | Priority |
|---|---|---|
| Commit Phase 0 changes (blocked by `.git` read-only) | Phase 0 | P0 |
| Phase 1 — Snort 3 IDS integration | Phase 1 | P0 |
| Phase 2 — Production security (TLS, gunicorn, cookie auth) | Phase 2 | P0 |
| Phase 3 — Pi 5 hardware validation | Phase 3 | P0 |

## Session handoff

See `docs/SESSION_HANDOFF.md` for the exact checkpoint and next action.

## Git permission diagnosis

- `.git` directory has Hidden attribute; `CodexSandboxUsers` has `RX` (read/execute) only — no Write
- `.git/objects` cannot have directories created in it (`FileNotFoundError`)
- `git add`/`git commit` fail: `Unable to create .git/index.lock`
- `GIT_INDEX_FILE` workaround fails because Git still needs to write objects to `.git/objects`
- **Required fix:** restore Write permission on `.git` for the running user, or run in a writable workspace
