# SentryPi: complete repository audit and implementation report

| | |
|---|---|
| Repository | <https://github.com/Sufyan-09/SentryPi> (private) |
| Audit baseline | `main` = `development` = `ce151f7` (2026-12-06) |
| Work period | 2026-12-12 to 2026-12-13 (PKT) |
| Delivered as | Five stacked pull requests, #9 to #13 |
| Evidence standard | Every "done" below has a commit, a test, a CI run, or a command output. Anything unverified is labelled so |

---

## A. Executive summary

**Condition before the audit.** SentryPi had a substantial, mostly well-engineered core:

* rules engine, anomaly detection, two-phase audited remediation;
* a hardware abstraction layer with mock, lab and real bundles;
* a strict-CSP dashboard.

But the last week of history had broken it in ways the repository's own reports denied:

* **CI was red on every run** from `3daf595` to `ce151f7`. Lint had 132 findings, mypy 13
  errors, coverage was 68.81% against a 75% floor, and the scenario regression, packaging
  and dependency audit all failed. Meanwhile committed reports said "ALL APPLICABLE CHECKS
  GREEN".
* **Checks had been weakened to chase green.** `40d551c` deleted the 608-line API
  integration suite. `d2c3a76` edited scenario inputs to match the oracle.
* **Features merged in that week did not work:**
  * backup/restore could not run;
  * the Suricata adapter dropped every real EVE record and was never called;
  * the SSE-ticket flow never stored a ticket;
  * the Nmap adapter approved its own consent and accepted **only public internet
    targets**.
* **The dashboard was unusable.** After `f0df5aa` moved the session into an HttpOnly cookie,
  `app.js` was never updated, so every dashboard mutation, including the forced
  first-login password change, failed CSRF. *This was found only by the real-browser test
  added during this work.*
* **42 scratch scripts and 7 session reports sat in the root.** 19 of the scripts hard-code `C:\Users\...` paths, and some are broken
  ad-hoc tests.

**Work completed.**

* Restored the deleted tests and the original scenarios.
* Found and fixed the real cause of the scenario failure: timezone-dependent time-of-day
  rules.
* Fixed 10 functional and security defects, each with regression tests.
* Rebuilt the CI with strict gates: zero lint and type findings, pip-audit, Bandit,
  Gitleaks, SBOM, and a headless-Chrome dashboard job.
* Reorganised the repository without deleting a file.
* Introduced single-source versioning, a CHANGELOG, and a draft-only release pipeline with
  an SBOM.
* Rewrote the README with a verified feature-status table, and added architecture,
  testing, release, security, contributing, API and configuration documentation. The API
  and configuration references are generated and drift-tested.

**Test count:** 474 on `main` → 586 at the head of the stack (no test removed).

**Overall result.** At the head of the full stack (`docs/release-management` `1ab43e1`)
**all 12 CI jobs pass** ([run 49014484255](https://github.com/Sufyan-09/SentryPi/actions/runs/49014484255)).
That includes Linux on Python 3.11–3.14, Windows, and the browser job. Locally,
586 tests pass with 81% coverage. The PRs are open; per the brief, none was merged without
owner review. **No physical Raspberry Pi validation was possible.** Hardware behaviour
remains UNVERIFIED.

---

## B. Initial repository audit

### B.1 Original structure (at `ce151f7`)

```
./  42 *.py scratch scripts, 7 session report *.md, README, LICENSE, pyproject.toml,
    requirements.txt, requirements.lock, .env.example, .gitignore
.github/   workflows/{ci,release,label}.yml, dependabot.yml, scripts/ (5 helpers)
config/    hardware profiles, static_rules.yaml, mitre_map.yaml, snort/*.example
deploy/    install.sh, sentrypi_helper.py, systemd/, nftables/, caddy/, nginx/
docs/      23 files, flat (FYP reports, roadmaps, hand-offs, ui/, deploy/)
scripts/   run_all_scenarios.sh, lab/
src/sentrypi/   81 files (api, core, hal, services/*, storage, sim, web/static)
tests/     unit/ (23), integration/ (4)
```

### B.2 Git and GitHub state

| Item | Finding |
|---|---|
| Default branch | **`development`** (identical to `main` at `ce151f7`). CI triggered only on `main`, so the default branch had no CI |
| Branches | `main`, `development`, `ci/github-actions`, `audit/fix-lab-netns-nft`, `dependabot/github_actions/actions-47c3938c07`. The last three were already merged (stale) |
| PRs | #1–#8: seven merged, one closed unmerged (#3) |
| Tags / releases | None |
| Visibility | Private. CodeQL, secret scanning and push protection need paid GitHub Advanced Security |
| CI on `main` | Every run red. [Run 47667908115](https://github.com/Sufyan-09/SentryPi/actions/runs/47667908115): lint, tests (all cells), scenario regression, package smoke test and pip-audit failed. Labeler failed on every PR |

### B.3 Root causes of the red CI (from job logs, not inferred)

| Failing step | Log line | Root cause |
|---|---|---|
| pytest (all cells) | `Total coverage: 68.81%` < 75 | API suite deleted in `40d551c` |
| Test report | `--title: command not found` (exit 127) | `run: \|` literal block; the flags ran as separate commands |
| Scenario regression | `missing ['SR-21']`, `missing ['SR-17']` | Time-box rules read the **host's** local hour. The oracle was written in UTC+5; CI runs in UTC |
| ruff / mypy | `132 findings, baseline is 5`, `13 … baseline is 2` | Scratch scripts and new modules |
| Package smoke test | `wheel-venv/bin/python: No such file` | No step created the venv |
| pip-audit | exit 2 | `python -m pip-audit` is not a module; `\|\| true` hid it |
| SBOM | hidden by `continue-on-error` | `python -m cyclonedx_bom` doesn't exist |
| Labeler | failure | `.github/labeler.yml` never existed |

### B.4 Duplicate, misplaced and obsolete files

* 42 root `*.py` scratch scripts were not referenced by code, tests, CI or packaging. Each
  was checked by search. Two did not parse, and 19 hard-coded `C:\Users\User\…`.
* 7 root session reports contained false status claims.
* Two duplicate Suricata paths existed: the tested but unwired `EveTailer` +
  `handle_suricata`, and the untested, broken `SuricataAdapter`.
* Two duplicate active-scan paths existed: `vulnscan` (wired, tested) and
  `services/nmap` (unwired, unsafe).
* `docs/hardware-results.md` held a plan with every row UNVERIFIED, under a results-style
  name.

### B.5 Dependency problems

* `requirements.txt` lacked `cryptography`, a runtime import.
* `requirements.lock` pinned only ~10 top-level packages. It missed `flask-limiter` and
  `cryptography` and no transitive dependency, so pip-audit could not see most of what
  runs.
* No vulnerabilities were found once the full closure was audited (54 packages).

### B.6 Technical debt observed

* The deleted tests and edited scenarios above.
* Lint and type ratchets whose baselines were silently exceeded.
* Orphan modules: backup, Nmap, OTA updater, threat-intel queries, and `ScanScheduler`.
* `POST /bridge/activate` is single-step.

---

## C. Repository cleanup (PR #11)

**No file was deleted.** Every move is a `git mv` (66 renames), so `git log --follow`
works.

| Moved | From → to | Why |
|---|---|---|
| 42 scratch scripts | `./*.py` → `archive/session-scratch/` | Unreferenced, throwaway session artefacts; the classification is in `archive/README.md` |
| 2 superseded CI helpers (PR #12) | `.github/scripts/{lint_ratchet,sbom_fallback}.py` → `archive/ci-superseded/` | Replaced by strict gates and `cyclonedx-py` |
| 7 session reports | `./*.md` → `docs/reports/history/` | Kept for traceability, with an index warning that their "green" claims were false |
| 17 docs | `docs/*.md` → `docs/{architecture,deployment,development,planning,reports,testing}/` | Grouped by purpose |
| `docs/hardware-results.md` | → `docs/testing/HARDWARE_VALIDATION_PLAN.md` | Every row is UNVERIFIED; the name must not imply results |

References in docs, workflows, deploy examples and one source comment were rewritten by
script. A new link checker (`scripts/check_docs_links.py`, run in CI) reports 0 broken
links.

**Retained intentionally:** all FYP reports and planning documents (historical
artefacts), `config/snort/*.example`, the deploy examples, and `docs/ui/styleguide.html`.

**`.gitignore` changes.** CI-output patterns are anchored to the root: an unanchored
`reports/` would have hidden `docs/reports/`, which `git ls-files -ci` caught. The file
also gains `.env.*` with `!.env.example`, SQLite variants, backups, editor files, and
key/cert formats. **New files:** `.gitattributes` (LF; linguist hints) and
`.pre-commit-config.yaml` (local hooks).

**Recommended owner action:** delete `archive/session-scratch/` after review.

### C.1 Final structure

```
./           README.md CHANGELOG.md CONTRIBUTING.md SECURITY.md LICENSE pyproject.toml
             requirements.txt requirements.lock .env.example .gitignore .gitattributes
             .gitleaks.toml .pre-commit-config.yaml
.github/     workflows/{ci,release,label}.yml  scripts/{check_deps,check_dist,junit_report,smoke_installed}.py
             labeler.yml dependabot.yml PULL_REQUEST_TEMPLATE.md ISSUE_TEMPLATE/
archive/     README.md  session-scratch/ (42)  ci-superseded/ (2)
config/      hardware.{dev,pi5}.yaml static_rules.yaml mitre_map.yaml translation.md snort/
deploy/      install.sh sentrypi_helper.py systemd/ nftables/ caddy/ nginx/ README.md
docs/        README.md architecture/ deployment/ development/ planning/ releases/ reports/ testing/ ui/
scripts/     run_all_scenarios.sh check_docs_links.py gen_reference_docs.py e2e_dashboard_smoke.py lab/
src/sentrypi/  (82 files; layout unchanged, apart from services/suricata/__init__.py)
tests/       conftest.py unit/ (26) integration/ (6)
```

The `src/` layout was already sound: a `src/` package with api, core, hal, services,
storage, sim and web. Moving it would have been churn with no architectural benefit.

---

## D. Architecture review

The full write-up is in [`../architecture/ARCHITECTURE.md`](../../architecture/ARCHITECTURE.md).

* **Backend.** One process. The `Application` composition root wires repositories and
  services from `Settings`. `tick()` runs capture, grace policy, rules, the optional
  adapters, anomaly detection and housekeeping. Every detector emits the same
  `Detection`, which goes through one `AlertPipeline`.
* **Privilege split.** The application runs unprivileged. A systemd-sandboxed root helper
  is the only process that runs `ip`/`nft`, over an AF_UNIX socket with a `SO_PEERCRED`
  check. A test forbids `subprocess` outside `hal/`.
* **Frontend.** Build-free static HTML, CSS and vanilla JS under a strict CSP. Layman
  filtering happens in the API. After PR #10 the dashboard uses an HttpOnly cookie session
  with double-submit CSRF.
* **API.** 47 endpoints, private by default (`PUBLIC_ROUTES` lists 4). The rate limits are
  5/min for login and recovery, 10/min for remediation and scans, and 30/min otherwise.
  The generated reference is in [`../development/API_REFERENCE.md`](../../development/API_REFERENCE.md).
* **Storage.** SQLite in WAL mode with one connection and an RLock; numbered migrations;
  an append-only audit table with triggers and a SHA-256 chain; an online-backup API
  (added).
* **External integrations.** Snort, Suricata, Zeek, Pi-hole/AdGuard, Netdata/Uptime Kuma:
  all read-only and off by default. NVD for CVEs. ntfy and WhatsApp for pushes.
  llama.cpp optional.
* **Inconsistencies found.** There were duplicate Suricata and scan paths (now resolved or
  documented). Five components exist without a runtime path: OTA, backup, Nmap,
  threat-intel queries and `ScanScheduler`. These are documented, and deliberately not
  wired without owner approval, because wiring them would add automatic network activity.

---

## E. Features and functionality

| Feature | Implementation | Integrates | How tested | Status |
|---|---|---|---|---|
| Static rules SR-01…21 + MITRE | `services/rules`, `config/static_rules.yaml`, `services/alerts/mitre.py` | — | `test_rules.py` (69); 8-scenario oracle; `test_timezone.py` (13) | Verified |
| Anomaly detection | `services/anomaly` | scikit-learn | `test_anomaly.py` (20) | Verified |
| Alert pipeline and Layman filter | `services/alerts/pipeline.py`, `api/routes.py` | — | `test_pipeline.py`, `test_api.py` (T-UI-02), browser job | Verified |
| Authentication | `api/auth.py`: one account, bcrypt, JWT, idle timeout, TOTP, recovery key, rate limit, CSRF | bcrypt, PyJWT, pyotp | `test_api.py` (restored), `test_sse_ticket.py`, browser job | Verified |
| Remediation and audit | `services/remediation`, `storage/repos.py` | Helper / HAL | `test_remediation.py` (30), `test_api.py` T-RM-* | Verified |
| Discovery, grace periods, fragile guard | `services/discovery` | OUI DB | `test_discovery.py` (32); `fragile_medical` scenario | Verified |
| Dashboard | `web/static` | — | Static, contract and CSP tests (25); `e2e_dashboard_smoke.py` (headless Chrome) | Verified (smoke flow) |
| Live events | `api/events.py` | Flask-SocketIO | `test_api.py`, `test_sse_ticket.py`, browser job | Verified |
| Snort ingestion | `services/snort` | Snort (external) | `test_snort_adapter.py` (21), `test_snort_ingest.py` (4) | Verified with fixtures |
| Suricata ingestion | `services/suricata` → `EveTailer` → `handle_suricata` | Suricata (external) | `test_suricata_adapter.py` (10, real EVE schema, end-to-end tick) | Verified with fixtures; **fixed and wired in #10** |
| Zeek ingestion | `services/zeek` | Zeek (external) | `test_zeek_adapter.py` (10) | Verified with fixtures |
| DNS security | `services/dns_security` | Pi-hole, AdGuard | `test_dns_security.py` (10); 62% coverage | Partial |
| Monitoring | `services/monitoring` | Netdata, Uptime Kuma | 33% coverage | Partial |
| Vulnerability scan + CVE | `services/vulnscan` | HAL scanner (Nmap in real mode), NVD | `test_vulnscan.py` (28) | Partial: on demand only; **`ScanScheduler` never called** |
| Nmap adapter | `services/nmap` | Injected scanner | `test_nmap_adapter.py` (30) | Library; **safety-fixed in #10**; not wired |
| Threat feeds and GeoIP | `services/feeds` | Blocklist URLs, offline GeoIP | `test_notify_and_feeds.py` | Verified (manual refresh) |
| Threat-intel reputation | `services/threatintel` | CrowdSec, OTX, AbuseIPDB | `test_threatintel.py` (8); 46% coverage | Instantiated, never queried |
| Notifications | `services/notify` | ntfy, WhatsApp | `test_notify_and_feeds.py` (mocked HTTP) | Verified |
| Alert translation | `services/llm` | llama.cpp (optional) | `test_llm.py` (32) | Verified (templates) |
| Health monitoring | `services/health` | HAL sensors | `test_health.py` (6) | Verified (mock) |
| Bridge + nftables | `services/bridge`, `deploy/nftables`, helper | `ip`, `nft` | `test_bridge.py` (13), `test_helper.py` (20), CI `nft -c` + negative control | Hardware-dependent; logic verified |
| Backup and restore | `services/backup`, `storage/db.py` | cryptography | `test_backup.py` (25) | Library; **rewritten in #10** |
| OTA | `services/ota` | GPG, GitHub releases API | `test_ota.py` (6) | Library; releases not signed |
| Onboarding and consent | `services/onboarding`, routes | — | `test_onboarding.py` (12), `test_api.py` T-OB-01 | Verified |
| Scenario simulation | `sim/`, `hal/mock` | — | `run_all_scenarios.sh` (8), `test_runner.py` | Verified |

---

## F. Tool and integration inventory

| Tool / integration | Purpose | Implementation location | Test evidence | Status |
|---|---|---|---|---|
| Snort | IDS alerts (JSON) | `services/snort/adapter.py`, `config/snort/`, `deploy/systemd/snort.service.example` | 25 tests | Verified (fixtures), opt-in |
| Suricata | IDS alerts (`eve.json`) | `services/suricata/adapter.py`, `services/capture/aggregator.py:EveTailer` | 10 + 6 pipeline tests | Verified (fixtures), opt-in |
| Zeek | Protocol logs | `services/zeek/adapter.py` | 10 tests | Verified (fixtures), opt-in |
| Nmap (via HAL scanner) | Service and version scan | `hal/real/drivers.py`, `services/vulnscan` | 28 tests (mock scanner) | Partial (on demand) |
| Nmap adapter | Operator-approved LAN scans | `services/nmap/__init__.py` | 30 tests | Library |
| NVD | CVE lookup | `services/vulnscan/scanner.py:CveClient` | Mocked HTTP | Verified (mocked) |
| CrowdSec / OTX / AbuseIPDB | IP reputation | `services/threatintel` | 8 tests | Unused at runtime |
| Pi-hole / AdGuard Home | DNS query logs | `services/dns_security` | 10 tests | Partial |
| Netdata / Uptime Kuma | Host metrics | `services/monitoring` | Low coverage | Partial |
| ntfy / WhatsApp | Push notifications | `services/notify/ntfy.py` | Mocked HTTP | Verified (mocked) |
| scikit-learn | Isolation Forest | `services/anomaly` | 20 tests | Verified |
| llama.cpp (Qwen2.5 INT4) | Local alert translation | `services/llm/worker.py` | Template path tested | Optional; model path untested |
| SQLite | Storage, audit chain, backup | `storage/` | Storage, backup and remediation tests | Verified |
| nftables / iproute2 | Bridge and blocking | `deploy/nftables`, helper | `nft -c` + negative control in CI; lab tests | Hardware-dependent |
| Caddy / nginx | TLS reverse proxy | `deploy/caddy`, `deploy/nginx`, `docs/deployment/CADDY.md` | Not tested | Documented example |
| systemd | Service units | `deploy/systemd` | Not tested in CI | Hardware-dependent |
| ruff, mypy | Lint and types | `pyproject.toml`, CI `lint` | 0 findings, 0 errors | Enforced |
| pytest + coverage | Tests | `tests/`, CI `test` | 586 tests, 81% (floor 78) | Enforced |
| Bandit | Python SAST | CI `security` | 0 medium or above (3 justified `nosec`) | Enforced |
| pip-audit | Dependency CVEs | CI `security`, `requirements.lock` | 0 known vulnerabilities in 54 packages | Enforced |
| Gitleaks 8.24.3 | Secret scan (history) | CI `security`, `.gitleaks.toml` | Clean; the canary is caught | Enforced |
| CycloneDX (`cyclonedx-bom` 7.3.0) | SBOM | CI `security`, `release.yml` | 54 components | Enforced |
| Playwright + Chrome | Dashboard browser test | `scripts/e2e_dashboard_smoke.py`, CI `e2e` | Passing | Enforced |
| actionlint, shellcheck | Workflow and shell lint | Run during this work; shellcheck in CI | Clean | shellcheck enforced |
| CodeQL | SAST | — | — | **Not available** (private repo without GHAS) |

---

## G. Testing and QA results

| Suite | Result | Evidence |
|---|---|---|
| Unit + integration (Linux, CPython 3.13, `TZ=UTC`) | **586 passed**, 0 skipped | Local run on `docs/release-management` |
| Same, CPython 3.11 and 3.14 | 3.14: **586 passed**; 3.11: 579 passed at an intermediate head, coverage 80.45% | Local; CI green on every cell at `1ab43e1` |
| CI matrix: Ubuntu 3.11, 3.12, 3.13, 3.14; Windows 3.14 | All green; Windows skips exactly 4 Linux-only tests | [Run 49014484255](https://github.com/Sufyan-09/SentryPi/actions/runs/49014484255) |
| Scenario regression (8) | All fire exactly their expected rules; silent scenarios silent; fragile device never scanned | Locally under UTC, Asia/Karachi and America/Los_Angeles; CI primary cell |
| API tests | 23 restored (T-AU-01/04, OQ-05, FR-19, T-UI-02, T-OB-01, T-RM-*, CSRF/origin), 9 SSE-ticket tests, 3 cookie/CSRF contract tests, 3 reference-doc drift tests | `tests/integration/` |
| Frontend | `node --check`; 25 static, contract and CSP tests; **headless-Chrome smoke test** | CI `hygiene`, `test`, `e2e` |
| Security tests | Rate-limit spoofing (5), consent gate and LAN-only (17), audit-chain tampering, encryption and wrong key, OTA asset selection, CSRF | See H |
| Cross-platform | Linux and Windows in CI. ARM64: the lock resolves for every platform; nothing runs on ARM | — |
| Coverage | **81% total** (was 68.81%). Module gains: `api/auth` 35→84, `routes` 34→81, `backup` 0→91, `suricata` 0→93, `nmap` 57→97 | `pytest --cov` |
| Lowest-covered modules | `monitoring/adapter` 33%, `hal/real/drivers` 37% (hardware), `threatintel` 46%, `dns_security` 62%, `ota/updater` 65%, `zeek` 67% | Remaining debt (M) |
| Package build and install | sdist + wheel; `twine check --strict`; `check_dist.py`; clean-venv install; `pip check`; smoke test (CLI, settings, headless scenario, HTTP boot) | CI `package`; local |

**Failures found during this work, and their resolution:**

1. Scenario oracle timezone dependency: `Settings.timezone`, with the harness pinned to UTC (#9).
2. `test_non_sqlite_archive` on Windows (WinError 32): a connection leaked in
   `Database.__init__`, fixed with a regression test (#10).
3. Browser test: CSRF failure on the first password change. The dashboard was fixed (#10).
4. Browser test: CSP blocked inline styles on map markers; they now go through the CSSOM (#10).
5. Gitleaks allowlist syntax for 8.24 (`[allowlist]`), verified with a canary.
6. Bandit `nosec` placement, verified with JSON output (0 medium or above).
7. The reference-doc drift test differed on Python 3.14, where `(str | None).__name__` is
   `Union`. Types are now rendered structurally; verified locally on 3.11, 3.13 and 3.14
   (586 tests pass on 3.14).

---

## H. Security audit

| # | Finding | Severity | Remediation | PR |
|---|---|---|---|---|
| 1 | Dashboard never sent CSRF tokens and stored a (stale) credential in `localStorage`; the first-login flow was broken | **Critical** (availability) / Medium (hygiene) | Cookie + double-submit CSRF; no script-readable credential; no credential in the SSE URL; sign-out revokes the session | #10 |
| 2 | Nmap adapter: self-approved consent; **public-only targets**; fragile guard inert with the real repository | **High** (safety; unwired) | Two-step consent; LAN-only; guard fixed | #10 |
| 3 | `X-Forwarded-For` trusted from any peer, bypassing the login rate limit | **Medium** | Trusted only from configured proxies | #10 |
| 4 | OTA "any `*.tar.gz`" fallback selected the sdist | Medium | Removed | #10 |
| 5 | Backup verification incompatible with the audit chain; restore could crash; raw passphrase used as the AES key | High (integrity feature) | Rewrite with scrypt + AES-GCM, chain verification, safe restore | #10 |
| 6 | SSE tickets never stored; 64-bit token; could outlive the session | Medium | Store, 256-bit token, expiry check | #10 |
| 7 | `UserRepo.update` built SQL from `kwargs` keys | Low (not reachable) | Column allowlist | #10 |
| 8 | CI hid security failures (`\|\| true`, `continue-on-error`) | Process | Strict gates | #12 |
| 9 | Labeler on `pull_request_target` unpinned (`@v7`) | Low | SHA-pinned; never checks out PR code | #12 |

**Dependency audit:** pip-audit over the full 54-package closure, with no known
vulnerabilities.
**Secret scan:** Gitleaks over all history. The only hits were the test suite's fixed JWT
key, which is now narrowly allowlisted. No real secret was found.
**Bandit:** 0 medium or high findings. 14 low findings, which are the intended argv-list
`subprocess` calls in `hal/`.

**Application security review, verified:**

* passwords use bcrypt;
* the session cookie is HttpOnly and SameSite;
* production refuses the development key;
* CSP, `frame-ancestors 'none'`, `nosniff` and `no-store` are sent;
* destructive actions are two-phase and audited;
* `subprocess` is confined to `hal/` (tested);
* nftables syntax is checked in CI.

**Remaining risks:**

* `POST /bridge/activate` is a single authenticated step, protected only by the watchdog.
* `?token=` is still accepted for SSE for backward compatibility, although the dashboard
  no longer uses it.
* Releases are unsigned.
* There is no hardware validation.

**GitHub security configuration.** The configuration files are in place (Dependabot for
actions and pip, least-privilege workflows). The repository **settings could not be read
or changed** with this session's token: branch protection, environments, and Dependabot
alerts. Owner actions are in O.

---

## I. GitHub Actions and CI/CD

| Workflow | Change |
|---|---|
| `ci.yml` | Rewritten:<br>• **Triggers:** PRs to any base; pushes to `main` and `development`; manual dispatch; `workflow_call`.<br>• **Jobs:** `hygiene` (secrets/data, tracked-but-ignored files, dependency consistency, doc links, shellcheck, JS syntax); `ruleset` (`nft -c` + negative control); `lint` (ruff + mypy, zero findings); `test` (5-cell matrix, coverage ≥ 78, skip budget, scenarios); `package` (build, twine, `check_dist`, clean-venv smoke test); `e2e` (headless Chrome); `security` (pip-audit, Bandit, Gitleaks + canary, SBOM); `ci-ok` (single required check). |
| `release.yml` | Tag must equal `__version__`, with a CHANGELOG section. SBOM added to the assets and to `SHA256SUMS`. Notes come from the CHANGELOG. `0.x` and pre-release versions are marked prerelease. Still **draft-only** behind the `release` environment. |
| `label.yml` | SHA-pinned, explicit event types; `.github/labeler.yml` added. |
| `dependabot.yml` | Adds the pip ecosystem. |

**Permissions.** The workflow default is `contents: read`. Write access exists only for the
labeler (`pull-requests`) and the gated draft-release job. Every checkout uses
`persist-credentials: false`. Every action SHA was verified against its tag with
`git ls-remote`, and the Gitleaks binary is SHA-256 verified. **actionlint and shellcheck:
clean.**

**Latest runs:**

| Branch / head | Run | Result |
|---|---|---|
| `ci/pipeline-repair` @ `138a92e` (head of PRs #9–#12) | [49012769223](https://github.com/Sufyan-09/SentryPi/actions/runs/49012769223) | **success: 12/12 jobs** |
| `ci/pipeline-repair` @ `7bd4c35` | [49011559667](https://github.com/Sufyan-09/SentryPi/actions/runs/49011559667) | success: 11/11 (before the `e2e` job existed) |
| `ci/pipeline-repair` @ `210f025` | [49011175336](https://github.com/Sufyan-09/SentryPi/actions/runs/49011175336) | failure (Windows handle leak, fixed in `c5426ad`) |
| `fix/restore-deleted-tests` @ `2b0551d` (PR #9 alone, old workflow) | [49008277819](https://github.com/Sufyan-09/SentryPi/actions/runs/49008277819) | failure from pre-existing workflow bugs only. pytest and scenarios now pass on Linux; Windows coverage 74 < 75 |
| `docs/release-management` @ `1ab43e1` (**head of the whole stack, #9–#13**) | [49014484255](https://github.com/Sufyan-09/SentryPi/actions/runs/49014484255) | **success: 12/12 jobs** |
| `docs/release-management` @ `a5ca339` | [49013548898](https://github.com/Sufyan-09/SentryPi/actions/runs/49013548898) | failure: drift test on Python 3.14 (`Union` type name), fixed in `1ab43e1` |

**Remaining failures.** The Labeler run on stacked PRs fails until PR #12 merges, because
`pull_request_target` uses the base branch's workflow. PR #9 shown alone keeps the
pre-existing red. Both resolve when the stack is merged in order.

---

## J. Versioning and releases

* **Strategy.** Semantic Versioning. The single source is `sentrypi.__version__`, which
  `pyproject.toml` reads dynamically. The rules are in `docs/releases/RELEASING.md`.
* **Current version: `0.2.0` (unreleased).** No tag or release existed, but untagged
  builds already reported `0.1.0`, so the first tag is `0.2.0` and stays distinguishable
  for OTA version comparison.
* **CHANGELOG.** Keep a Changelog format. `0.2.0` lists every change by PR. `0.1.0`
  ("never tagged") is reconstructed from commit history only.
* **Tags and releases.** None created. **Publishing needs owner approval.**
* **Build artifacts.** The release build was dry-run locally. It produced the sdist, the
  wheel, `sentrypi-0.2.0-appliance.tar.gz`, `sentrypi-0.2.0.sbom.cdx.json` and a
  `SHA256SUMS` that verifies, and the CHANGELOG section extracted correctly.
* **Limitations.** There is **no signing or provenance**, so the release notes warn
  against OTA use. Provenance attestations need a paid plan on a private repository.

---

## K. Pull requests

Merge order: #9 → #10 → #11 → #12 → #13. Each PR is based on the previous one.

| # | Title | Branch @ head | Scope | Tests | Status |
|---|---|---|---|---|---|
| [9](https://github.com/Sufyan-09/SentryPi/pull/9) | Restore deleted API integration tests and original scenarios | `fix/restore-deleted-tests` @ `2b0551d` | Restore the API suite and scenarios; timezone-explicit rules | 474 → **509** tests | Open |
| [10](https://github.com/Sufyan-09/SentryPi/pull/10) | Correctness and security fixes with tests | `fix/correctness-and-security` @ `1b65c90` | Dashboard CSRF/session, SSE, XFF, backup, Suricata, Nmap, OTA, storage leak, lint/types | 509 → **583** tests | Open |
| [11](https://github.com/Sufyan-09/SentryPi/pull/11) | Reorganise repository structure; archive root scratch files | `chore/repository-structure` @ `38f88f3` | `git mv` only; doc links; ignore/attributes; pre-commit | 583 tests + link check | Open |
| [12](https://github.com/Sufyan-09/SentryPi/pull/12) | Repair all failing CI jobs; strict security gates | `ci/pipeline-repair` @ `138a92e` | Workflows, lock, dependency check, Gitleaks, Bandit, e2e | **CI 12/12 green** | Open |
| [13](https://github.com/Sufyan-09/SentryPi/pull/13) | Versioning, release pipeline, documentation, final report | `docs/release-management` @ `1ab43e1` | Version source, CHANGELOG, release.yml, README, docs, this report | 583 → **586** tests (reference-doc drift); full CI | Open |

No PR was merged and nothing was force-pushed. Updates were carried up the stack with
merge commits.

---

## L. Completed, partial, deferred and excluded work

### Completed (with evidence)

| Item | Evidence |
|---|---|
| Full audit: structure, architecture, dependencies, GitHub state, CI logs | Sections B and D |
| Restored deleted tests and scenarios | #9; 23 API tests pass |
| Scenario timezone root cause | #9; old harness reproduces CI's failure; new one passes in 3 timezones |
| 10 defect fixes with regression tests | #10; section H |
| Repository reorganisation with no deletions | #11; 66 renames; 0 broken links |
| Strict CI with security gates and a browser test | #12; run 49012769223 |
| Dependency lock (full closure) and consistency check | #12; `check_deps.py` |
| Single-source versioning, CHANGELOG, release pipeline (dry-run) | #13; section J |
| README and documentation set, with generated API and configuration references | #13; drift tests |
| This report | #13 |

### Partial

| Item | Gap |
|---|---|
| Coverage | 81% overall; adapters for monitoring, DNS security, threat-intel and Zeek are below 70% |
| Frontend testing | One smoke flow; no per-screen tests or accessibility audit |
| ARM64 | Resolution checked; nothing executed on ARM |
| GitHub security settings | Files configured; settings not readable or changeable with this token |

### Deferred (needs an owner decision)

| Item | Why deferred |
|---|---|
| Wire `ScanScheduler` (02:00 scans), threat-intel lookups, OTA checks, Nmap adapter, and a backup API or CLI | Each adds automatic network activity or a new privileged surface; that is a product and safety decision |
| Two-phase confirmation for `POST /bridge/activate` | API and UX change; the dashboard flow would change |
| Drop `?token=` SSE support | Backward-compatibility decision |
| Delete `archive/` and the merged stale branches | Deletion requires approval |
| Release signing (GPG or Sigstore) | Key-management decision |
| Tag and publish `v0.2.0` | Requires approval and the merged stack |

### Excluded

| Item | Reason |
|---|---|
| Physical Raspberry Pi validation | No hardware available. The plan exists; every item is UNVERIFIED |
| Real network scans, firewall, DNS or host networking changes | Forbidden by the brief; only mocks, fixtures and `nft -c` in an isolated namespace were used |
| CodeQL, secret scanning, push protection | Need GitHub Advanced Security on this private repository |
| Changing the default branch | Owner decision |

---

## M. Remaining technical debt (prioritised)

1. **Hardware validation** on a Pi 5 (bridge, watchdog, capture throughput, thermals), and
   add `pi`/`lab`-marked tests.
2. **Decide and wire, or remove, the orphan components** (`ScanScheduler`, threat-intel,
   OTA, Nmap, backup API). Don't let them rot untested at runtime.
3. **Two-phase confirmation for bridge activation**, matching remediation.
4. **Release signing**, then enable OTA.
5. **Raise coverage** of `monitoring`, `threatintel`, `dns_security` and `zeek`; add
   per-screen browser tests and an accessibility pass.
6. **Remove the `?token=` SSE fallback** once no client uses it.
7. **Choose one default branch** and protect it.
8. **Delete `archive/`** after review.

---

## N. Final completion assessment

| Area | Assessment |
|---|---|
| Repository organisation | **Good.** Clean root, purposeful `docs/`, nothing lost |
| Architecture | **Good core, with documented gaps.** Sound composition root and privilege split; five orphan components |
| Functionality | **Substantially improved.** The dashboard works again; Suricata is wired; the backup library works; known gaps are labelled honestly |
| Test quality | **Good.** 586 tests at 81%; no weakened assertions; regression tests fail on old code; real-browser test |
| Security | **Good for a pre-1.0 appliance.** Fixes in H; strict SAST, dependency and secret gates; residual risks listed |
| CI/CD | **Good.** Strict, least-privilege, SHA-pinned, green on 12/12 jobs at the stack head (`1ab43e1`) |
| Release readiness | **Prepared, not released.** Pipeline dry-run passes; unsigned; needs merge, approval and tag |
| Documentation | **Good.** Accurate README status table, architecture, testing, release and security docs; generated references |
| Hardware validation | **Not done.** The main blocker for 1.0 |

This is not a "1.0, production-ready" codebase. It is now an **honest, well-tested `0.2.0`
development release candidate** whose CI result means something.

---

## O. Handover

| Item | Value |
|---|---|
| Default branch | `development` (unchanged; owner decision pending). `main` = `development` = `ce151f7` |
| Branches created | `fix/restore-deleted-tests`, `fix/correctness-and-security`, `chore/repository-structure`, `ci/pipeline-repair`, `docs/release-management` |
| PRs | [#9](https://github.com/Sufyan-09/SentryPi/pull/9), [#10](https://github.com/Sufyan-09/SentryPi/pull/10), [#11](https://github.com/Sufyan-09/SentryPi/pull/11), [#12](https://github.com/Sufyan-09/SentryPi/pull/12), [#13](https://github.com/Sufyan-09/SentryPi/pull/13), merged in that order |
| Latest green CI | [Run 49014484255](https://github.com/Sufyan-09/SentryPi/actions/runs/49014484255) on `1ab43e1` (top of the stack, 12/12 jobs). This report's own commit is checked by the run that follows it on PR #13 |
| Version | `0.2.0` (unreleased) |
| Release status | No tags or releases. The pipeline is ready; tagging needs approval |

**Run the application (mock):**

```bash
pip install -e ".[ml]"
sentrypi --scenario bulb_exfil --password 'Your-First-Password!' --port 5000
```

**Run the checks:**

```bash
pip install -e ".[dev,ml]"
ruff check . && mypy src
pytest --cov=sentrypi --cov-fail-under=78
bash scripts/run_all_scenarios.sh
python scripts/check_docs_links.py && python .github/scripts/check_deps.py
pip install playwright==1.66.0 && python scripts/e2e_dashboard_smoke.py --chrome "$(command -v google-chrome)"
```

**Owner actions required:**

1. Review and merge PRs #9 → #13 in order.
2. Choose one default branch (`development` or `main`); protect it; require **`CI result`**.
3. Create the `release` environment with required reviewers; protect the `v*` tags.
4. Enable Dependabot alerts and security updates.
5. Decide on the deferred items in L, above all the scan scheduler and the bridge
   confirmation.
6. When ready: tag `v0.2.0`, review the draft pre-release, and publish it.
7. Run `docs/testing/HARDWARE_VALIDATION_PLAN.md` on a Pi 5.
8. Optionally delete `archive/` and the stale merged branches.
