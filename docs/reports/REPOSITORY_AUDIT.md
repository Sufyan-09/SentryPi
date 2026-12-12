# SentryPi — Repository Audit

**Audit date:** 2026-12-04  
**Commit examined:** `bdb975d` (`Merge pull request #5 ...`), branch `main`, working tree clean  
**Working directory:** `C:\Users\User\Documents\GitHub\SentryPi`  
**Constraint:** assessment only — no files modified, no commits created, no dependencies installed.

**Gap:** The user-promised "major reference/test report" has not been provided. The file `07_MASTER_IMPLEMENTATION_PLAN.md` referenced by `docs/planning/STATUS.md:3` does not exist in the repository. The comparison table required by the master execution prompt (reference requirement → existing implementation → missing work → recommendation) cannot be completed until that report is supplied.

---

## A. Repository structure

| Category | Path | Contents |
|---|---|---|
| Source | `src/sentrypi/` | 62 Python files, ~11,850 lines |
| Tests | `tests/` | 21 test files + `conftest.py`, ~4,509 lines |
| Config | `config/` | `static_rules.yaml` (21 rules), `mitre_map.yaml`, `hardware.dev.yaml`, `hardware.pi5.yaml` |
| Deploy | `deploy/` | `install.sh`, `sentrypi_helper.py`, `nftables/sentrypi.nft`, `systemd/sentrypi.service`, `systemd/sentrypi-helper.service` |
| Scripts | `scripts/` | `run_all_scenarios.sh` |
| CI/CD | `.github/workflows/` | `ci.yml`, `release.yml`, `label.yml`; `dependabot.yml` |
| Docs | `docs/` | `STATUS.md`, `CI_CD.md`, `BRAINSTORM.md`, `ui/AUDIT.md`, `ui/UI-P01-*.md`, `ui/DESIGN_SYSTEM.md`, `ui/contrast-report.md` |
| Root | `.env.example`, `pyproject.toml`, `requirements.txt`, `README.md`, `LICENSE` |

### Source package layout

```
src/sentrypi/
  app.py               Flask factory + process entry point
  clock.py             Clock / FrozenClock
  context.py           Application DI wiring + tick pipeline
  settings.py          Settings model (pydantic-settings)
  api/                 auth.py, events.py, routes.py
  core/                models.py, events.py, ids.py
  hal/                 __init__.py, interfaces.py, errors.py
  hal/mock/            drivers.py, generator.py
  hal/lab/             __init__.py
  hal/real/            drivers.py
  services/
    alerts/            pipeline.py, mitre.py
    anomaly/           model.py, service.py
    bridge/            manager.py
    capture/           aggregator.py
    discovery/         registry.py
    feeds/             manager.py
    health/            monitor.py
    llm/               templates.py, worker.py
    notify/            ntfy.py
    onboarding/        service.py
    ota/               updater.py
    remediation/       service.py
    rules/             engine.py
    vulnscan/          scanner.py
  sim/                 runner.py, scenarios.py
  storage/             cache.py, db.py, repos.py, retention.py, migrations/001_initial.sql
  web/static/          index.html, app.js, base.css, components.css, tokens.css, icons.svg
```

---

## B. Feature implementation status

Each feature is assigned one of: COMPLETE, MOSTLY COMPLETE, PARTIALLY COMPLETE, IN DEVELOPMENT, PLANNED, NOT STARTED, BROKEN, UNVERIFIED, BLOCKED. Evidence cites specific files and lines.

| # | Feature | Status | Evidence | Gap / notes |
|---:|---|---|---|---|
| 1 | Configuration / startup validation | COMPLETE | `settings.py:32-112`; prod default-secret guard `settings.py:98-99` | Env matrix documented but not exhaustive |
| 2 | Core models / events / IDs | COMPLETE | `core/models.py`, `core/events.py`, `core/ids.py` | Unit coverage high |
| 3 | Storage / schema / audit | COMPLETE | `storage/migrations/001_initial.sql`; WAL; append-only triggers; `storage/repos.py` hash chain | Backup/DR not implemented |
| 4 | HAL interfaces + mock | COMPLETE | `hal/interfaces.py` (6 protocols); mock drivers; import guard `hal/__init__.py:12` | Real/lab paths separate |
| 5 | Scenario simulator | MOSTLY COMPLETE | `sim/scenarios.py` (8 scenarios); `sim/runner.py` | Two scenario mismatches verified (see F.2/F.3) |
| 6 | Static rules (SR-01…SR-21) | COMPLETE | `config/static_rules.yaml`; `services/rules/engine.py` | Real-traffic tuning pending |
| 7 | Alert pipeline + MITRE | COMPLETE | `services/alerts/pipeline.py`, `services/alerts/mitre.py` | None material |
| 8 | Authentication + MFA | MOSTLY COMPLETE | `api/auth.py:81-84` (bcrypt 12), `35-36` (jwt/pyotp imports), `133-162` (bootstrap), `231-272` (JWT/idle), `345-371` (TOTP/recovery) | 27 tests blocked locally by missing `jwt`; TOTP secret plaintext |
| 9 | REST API | MOSTLY COMPLETE | 42 route decorators in `api/routes.py`; auth guard `PUBLIC_ROUTES:41-46`; same-origin `routes.py:129-135`; Layman filter `routes.py:48-68,104-126` | No OpenAPI contract (`docs/openapi.yaml` absent) |
| 10 | Remediation | MOSTLY COMPLETE | `services/remediation/service.py` two-phase; request→confirm→execute→audit→rollback; target validation `service.py:275-308` | Real actuation unverified; `dns_block` decision conflict (`docs/planning/STATUS.md:86` vs code) |
| 11 | Discovery | PARTIALLY COMPLETE | `services/discovery/registry.py` passive frames, OUI seed, fragile classifier, grace policy | No real OUI DB, no DHCP lease ingestion, no real mDNS/SSDP producer |
| 12 | Anomaly detection | PARTIALLY COMPLETE | `services/anomaly/model.py` pure Isolation Forest + optional sklearn backend | One reproduced sklearn test failure (`tests/unit/test_anomaly.py:85-88`) |
| 13 | Feeds + GeoIP | PARTIALLY COMPLETE | `services/feeds/manager.py` Tor/FireHOL/Hagezi; private-IP guard `manager.py:280-284` | No feed signature verification |
| 14 | Vulnerability scanning / CVE | PARTIALLY COMPLETE | `services/vulnscan/scanner.py` NVD client; Shodan off by default `scanner.py:15-16` | No credentialed scans; live APIs unverified |
| 15 | Notifications | MOSTLY COMPLETE | `services/notify/ntfy.py` ntfy + WhatsApp fallback; redaction `ntfy.py:198-206` | Live APIs untested; predictable ntfy topic |
| 16 | LLM explanations | PARTIALLY COMPLETE | `llm/templates.py` template fallback + validator; `llm/worker.py` llama backend | Never run against a real GGUF |
| 17 | Onboarding | PARTIALLY COMPLETE | `onboarding/service.py` consent gate/step machine; T-OB-01 passes in API | AP mode unimplemented `hal/real/drivers.py:525-533`; init script absent |
| 18 | Dashboard | MOSTLY COMPLETE | `web/static/app.js` (~32 KB) vanilla JS; Pro/Layman toggle | No automated e2e/a11y |
| 19 | SSE + Socket.IO | MOSTLY COMPLETE | `api/events.py` authenticated streams; mode filtering; `_client_alive()` stub `events.py:158-159` | Query-string token; dead-stream persistence |
| 20 | Bridge manager (mock) | MOSTLY COMPLETE | `services/bridge/manager.py` state machine, 90 s watchdog, rollback | Mock-only verification |
| 21 | Real HAL + privileged helper | PARTIALLY COMPLETE | `hal/real/drivers.py`; `deploy/sentrypi_helper.py` fixed verb allow-list, argv-only, `SO_PEERCRED` | AP mode missing; 26% coverage; never run on Pi |
| 22 | Netns lab | BLOCKED | `hal/lab/__init__.py` exists | 0% coverage; lab scripts absent (`scripts/lab/` missing) |
| 23 | Pi packaging / systemd | PARTIALLY COMPLETE | `deploy/install.sh`, two units, nft ruleset, secret generation | No Pi run; dev server; no OS package handling |
| 24 | OTA updater | PARTIALLY COMPLETE | `services/ota/updater.py` GPG/SHA verification; unsigned rejection | Asset-name mismatch (`sentrypi.tar.gz` vs `sentrypi-<ver>-appliance.tar.gz`); placeholder URL `updater.py:166` |
| 25 | Health monitor | MOSTLY COMPLETE | `services/health/monitor.py` thermal/disk/throttle | Pi sysfs/vcgencmd paths unverified |
| 26 | CI/CD | PARTIALLY COMPLETE | `.github/workflows/ci.yml` 5-cell matrix; lint ratchets; coverage floor; package smoke; nft syntax job | No green run observed (GitHub API 404 unauthenticated; `gh` not installed) |
| 27 | Test suite | PARTIALLY COMPLETE | 428 collected; 390 passed / 10 skipped / 1 failed / 27 errors locally | 27 errors = missing `jwt`; 1 failure = sklearn skip guard |
| 28 | OpenAPI contract | NOT STARTED | `docs/openapi.yaml` absent | DEC-08 unmet |
| 29 | TLS / HTTPS | NOT STARTED | No TLS termination anywhere | C-9 open (`docs/planning/STATUS.md:222`) |
| 30 | Release signing | NOT STARTED | `release.yml:184-185` explicitly unsigned | OTA rejects unsigned updates |
| 31 | Hardware validation | NOT STARTED | No `docs/testing/HARDWARE_VALIDATION_PLAN.md`; HIL-01…14 never run | Pi 5 untested |
| 32 | Release documentation | NOT STARTED | `INSTALL`/`RECOVERY`/`MAINTENANCE`/`LIMITATIONS`/`CHANGELOG` absent | Operator runbooks missing |
| 33 | Hardening / e2e / a11y / perf | NOT STARTED | No `tests/system/`; no Playwright/axe/pip-audit | Production quality gates absent |
| 34 | IDS/NSM integration | IN DEVELOPMENT | `EveTailer` `services/capture/aggregator.py:236` + Scapy capture | No Suricata/Zeek/Snort deployment |
| 35 | Observability | PARTIALLY COMPLETE | `/health`, logs, health snapshots | No Prometheus metrics, tracing, dashboards |
| 36 | Backup / DR | NOT STARTED | No backup/restore implementation | LUKS/read-only-boot decisions open |

---

## C. Verified local test results (executed, not claimed)

Run with `C:\Python314\python.exe -m pytest -q -p no:cacheprovider` on Windows, Python 3.14.6, no `.venv`, pytest 8.4.2:

| Metric | Result |
|---|---|
| Tests collected | 428 |
| Passed | 390 |
| Skipped | 10 |
| Failed | 1 (`test_anomaly.py::...[sklearn]`) |
| Errors | 27 (all `ModuleNotFoundError: No module named 'jwt'` at `api/auth.py:35`) |
| Lint (ruff 0.16.4) | 6 findings: 5 × `UP042` (str+Enum), 1 × `I001` (import sort) |
| Mypy | Not installed locally |
| Scenario replay | All 8 scenarios pass count-based assertions; exact rule sets differ for `c2_beacon_fanout` (expects SR-12, gets SR-18) and `new_device_3am` (expects SR-05/SR-21, gets SR-09) |

**Interpretation:** the 27 errors are an environment gap (PyJWT/pyotp not installed), not proof that auth is broken. `requirements.txt:10-11` lists both as dependencies. The one failure is a genuine test-design defect: `build_model()` does not import sklearn, but `fit()` does, and the skip guard only wraps `build_model()`.

---

## D. Confirmed bugs and technical defects

| ID | Severity | Finding | Evidence |
|---:|---|---|---|
| D-01 | High | Layman mode leaks device metadata (MAC, IP, hostname, vendor, model, services) | `routes.py:48-68` (`PRO_KEYS` omits these), `routes.py:126` (`_DEVICE_KEYS`), `core/models.py:83-109` (`Device.to_dict()`); direct probe reproduced |
| D-02 | High | New-device detection not exercised by `new_device_3am` scenario | Mock announcements pre-create devices (`hal/mock/generator.py:259-279`); `observe_frame()` returns `None` for existing devices (`registry.py:225-228`); scenario clock frozen at non-03:00 (`scripts/run_all_scenarios.sh:49,53`) |
| D-03 | High | C2 fan-out scenario cannot trigger `SR-12` | Generator caps destinations at 12 per device (`generator.py:50,67-70`); rule requires >500 (`static_rules.yaml:183-195`); replay got `SR-09`, not `SR-12` |
| D-04 | Medium | Scenario oracle is count-only, not rule-set based | `scripts/run_all_scenarios.sh:31-40,58-60` |
| D-05 | Medium | Anomaly sklearn skip guard wrong | `test_anomaly.py:85-88` wraps `build_model()` but import happens in `fit()` at `model.py:247` |
| D-06 | Medium | SSE disconnect stub | `_client_alive()` always returns `True` (`events.py:158-159`) |
| D-07 | High | OTA update path nonfunctional | Updater expects `sentrypi.tar.gz` (`updater.py:200-206`); release produces `sentrypi-<ver>-appliance.tar.gz` (`release.yml:121-125`); placeholder URL `updater.py:166`; unsigned refusal `updater.py:144-145` |
| D-08 | High | Production runs Werkzeug dev server | `app.py:249-251`; `sentrypi.service:27` |
| D-09 | High | No TLS/HTTPS termination | No TLS config anywhere; `deploy/README.md:74-76` documents LAN exposure without TLS |
| D-10 | Medium | JWT in `localStorage` + SSE query string | `app.js:129,161,194,225`; `events.py:56` |
| D-11 | Medium | TOTP secrets plaintext in SQLite | `001_initial.sql:124`; `auth.py:345-346` |
| D-12 | Medium | ntfy topic predictable, public channel | `core/ids.py:65-67` (fixed salt); `ntfy.py:316-320` (hostname fallback); `ntfy.py:140,147` (ntfy.sh public) |
| D-13 | Medium | Feed integrity trust-on-origin | `feeds/manager.py:37-47,146-178` |
| D-14 | Medium | No dependency lockfile / pip-audit / SBOM / SAST | `requirements.txt:1-12` (ranges only); `pyproject.toml:10-35` (ranges only); `dependabot.yml:4-11` (Actions only) |
| D-15 | Medium | Installer OS assumptions | `install.sh:39` (`rsync`), `45-48` (venv), `53` (`scapy/nmap/zeroconf` import check) without installing OS packages |
| D-16 | High | AP onboarding mode unimplemented | `hal/real/drivers.py:525-533` raises `HalUnavailable` |
| D-17 | Medium | `dns_block` documentation/code conflict | `service.py:37` lists it; `docs/planning/STATUS.md:86` says excluded (DEC-10) |
| D-18 | Medium | `_same_origin()` accepts missing `Origin` header | `routes.py:129-135` |
| D-19 | Low | In-memory rate limiter | `app.py:195` (`storage_uri="memory://"`) |
| D-20 | Low | Bootstrap password printed to journal | `auth.py:146-162`; `install.sh:81` |
| D-21 | Low/Info | `CAP_NET_ADMIN` in app unit; nft default `accept` | `sentrypi.service:32-33`; `sentrypi.nft:30,42,59,70` |

---

## E. Security assessment summary

**No Critical finding confirmed.** Highest-impact issues are privacy and production-readiness problems.

| Severity | Count | Examples |
|---|---:|---|
| Critical | 0 | — |
| High | 5 | D-01 (Layman leak), D-07 (OTA nonfunctional), D-08 (dev server), D-09 (no TLS), D-16 (AP mode missing) |
| Medium | 9 | D-02, D-03, D-05, D-06, D-10, D-11, D-12, D-13, D-14 |
| Low | 5 | D-15, D-17, D-18, D-19, D-20 |
| Informational | 1 | D-21 |

**Confirmed positive controls:** bcrypt cost 12 (`auth.py:84`), session-based revocation (`auth.py:242-272`), prod-secret guard (`settings.py:98-99`), privilege separation (`deploy/sentrypi_helper.py` + systemd sandboxing), append-only audit (`storage/repos.py`), CSP (`app.py:111-115`), GeoIP private-IP guard (`feeds/manager.py:280-284`), Shodan off by default (`vulnscan/scanner.py:15-16`).

---

## F. Documentation drift (README / STATUS / CI docs vs. measured reality)

| Claim | Source | Measured |
|---|---|---|
| "334 passed, 4 skipped" | `README.md:104` | 428 collected; 390 passed / 10 skipped / 1 failed / 27 errors |
| "418 passed, 4 skipped; 422 collected" | `docs/planning/STATUS.md:16,33` | 428 collected |
| "79% coverage" | `docs/planning/STATUS.md:19,34` | Prior run excluding blocked files measured 67%; not directly comparable |
| "4 commits" / "single commit" | `docs/planning/STATUS.md:36,143` | 6 commits visible on `main` |
| "41 handlers" | `docs/planning/STATUS.md:84` | 42 route decorators |
| "all 8 scenarios as specified" | `docs/planning/STATUS.md:72` | Count-based replay passes; exact rule sets differ for 2 scenarios |
| "DNS-block correctly excluded (DEC-10)" | `docs/planning/STATUS.md:86` | Code supports `dns_block`; helper implements `dns.block` |
| CI green | implied by docs | UNVERIFIED |

---

## G. Reference report status

The master execution prompt requires analysis of a "major reference/test report" and a comparison table. That report has **not been provided** in this conversation. `07_MASTER_IMPLEMENTATION_PLAN.md` (referenced at `docs/planning/STATUS.md:3`) does not exist in the repository. This is a blocker for Step 4 of the master prompt, not for the repository audit itself.

**Next step:** request the reference report, then complete the comparison table in `docs/architecture/OPEN_SOURCE_TOOL_ASSESSMENT.md`.

---

## H. Recommended first phase

**P0 — Truth, safety, and core correctness (1–2 weeks)**

Fix D-01 (Layman leak), D-02/D-03 (scenario fidelity + oracle), D-05 (anomaly skip guard), D-12 (ntfy topic), D-14 (lockfile/pip-audit), regenerate README/STATUS metrics. This establishes a trustworthy baseline before any new integration.
