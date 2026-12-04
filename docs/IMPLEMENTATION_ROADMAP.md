# SentryPi — Implementation Roadmap

**Date:** 2026-12-04  
**Based on:** `docs/REPOSITORY_AUDIT.md`, `docs/OPEN_SOURCE_TOOL_ASSESSMENT.md`, live repository inspection  
**Status:** Phase 0 complete (code verified, uncommitted due to `.git` read-only); Phases 1–7 not started

## Priorities

- **P0** — Critical correctness/security (truth, safety, baseline)
- **P1** — Essential product capability (detection depth, operations)
- **P2** — Product hardening and quality (testing, release)
- **P3** — Optional advanced integrations

---

## Phase 0 — Truth, safety, and core correctness — **P0** — COMPLETE

**Objective:** Make repository claims match reality; remove confirmed privacy/detection defects; establish a green, trustworthy test baseline. **All acceptance criteria met (code verified; uncommitted pending Git write access).**

**Features/fixes:**
1. Fix Layman device-field leakage — strip MAC/IP/hostname/vendor/model/services from Layman device payloads (`api/routes.py:48-68,104-126`; `core/models.py:83-109`).
2. Emit `device_new` on first device creation by announcement so `new_device_3am` fires `SR-05`/`SR-21` (`services/discovery/registry.py:225-292`; `context.py:317-328`).
3. Anchor `new_device_3am` scenario clock to 03:00 local (`scripts/run_all_scenarios.sh:49,53`; `sim/scenarios.py`).
4. Fix C2 fan-out generator to allow >500 distinct contacts so `SR-12` can fire (`hal/mock/generator.py:50,67-70`; `sim/scenarios.py:318-333`).
5. Replace scenario count oracle with exact expected rule sets (`scripts/run_all_scenarios.sh:31-40,58-60`).
6. Fix anomaly sklearn skip guard — validate backend in `build_model()` or catch import in `fit()` (`tests/unit/test_anomaly.py:85-88`; `services/anomaly/model.py:247`).
7. Randomize/secure the ntfy topic; document third-party egress (`services/notify/ntfy.py:140,147,198-206,316-320`; `core/ids.py:65-67`).
8. Add dependency lockfile + pip-audit/SBOM job (`requirements.txt`; `pyproject.toml`; `.github/workflows/ci.yml`).
9. Regenerate README/STATUS metrics so they match measured output; remove stale claims.

**Existing code affected:** `api/routes.py`, `core/models.py`, `services/discovery/registry.py`, `context.py`, `hal/mock/generator.py`, `sim/scenarios.py`, `scripts/run_all_scenarios.sh`, `tests/unit/test_anomaly.py`, `tests/integration/test_api.py`, `services/notify/ntfy.py`, `core/ids.py`, `README.md`, `docs/STATUS.md`.

**New files:** `requirements.lock`, `tests/unit/test_snort_*` (placeholder for phase 1), none else in phase 0.

**Database changes:** None.

**Dependencies:** None beyond declared runtime/test deps.

**External tools:** None.

**Security implications:** Privacy regression fix (D-01); no new exposure; keep Layman filtering server-side.

**Testing strategy:** Layman device-payload test; new-device rule-set test; C2 rule-set test; anomaly skip test; full suite with PyJWT/pyotp/scikit-learn/fakeredis installed.

**Acceptance criteria:**
- All 8 scenarios assert exact expected rule sets and pass.
- Layman device responses contain no MAC/IP/hostname/vendor/model/services.
- Tests pass with all declared dependencies installed.
- Docs figures match measured output.
- Ruff clean at CI baseline (5) or findings intentionally accepted.

**Estimated complexity:** Low-medium.

**Rollback:** All changes are backwards-compatible within the mock path; real HAL untouched.

---

## Phase 1 — Snort 3 IDS integration — **P0** — 3–4 weeks

**Objective:** Integrate Snort 3 as a separate IDS process whose alerts reach the existing SentryPi detection pipeline. Snort is the mandated intrusion-detection engine; Suricata is NOT added concurrently (per master prompt: do not integrate both merely to increase tool count).

**Features:**
1. Snort 3 build/install documentation for Debian ARM64 (Pi 5) — source build steps, dependency list, CAP_NET_RAW requirement.
2. Example `snort.conf` and constrained community ruleset under `config/snort/`.
3. New service `src/sentrypi/services/snort/adapter.py` — reads Snort JSON alert output (stdout/socket/file), validates, normalizes `sid/gid/msg/priority/classification` into `Observation`/`Detection` objects.
4. Wire adapter into `Application` (`context.py`) — optional, behind a settings flag `SENTRYPI_SNORT_ENABLED`.
5. Map Snort priority/classification to existing `Severity`; apply SentryPi cooldown/dedup via `AlertPipeline`; store in SQLite; expose on dashboard/notifications.
6. Snort status endpoint (read-only) on the API (`api/routes.py`).
7. systemd unit snippet for Snort (optional, operator-installed) — `CPUQuota`/`MemoryMax` caps, `CAP_NET_RAW`, restart policy.
8. Tests: installation/version verification, config validation (`snort -T`), rule loading, PCAP replay, controlled traffic detection, alert output parsing, malformed/truncated JSON handling, duplicate alert handling, service restart behavior, resource measurement, ARM64 deployment notes.

**Existing code affected:** `context.py`, `api/routes.py`, `settings.py` (add snort flags), `services/alerts/pipeline.py` (external-detection path if not already generic).

**New files:**
- `src/sentrypi/services/snort/__init__.py`
- `src/sentrypi/services/snort/adapter.py`
- `config/snort/snort.conf.example`
- `config/snort/rules/` (placeholder, empty or community rules referenced)
- `config/snort/threshold.conf.example`
- `deploy/systemd/snort.service.example` (operator-installed only)
- `tests/unit/test_snort_adapter.py`
- `tests/integration/test_snort_ingest.py`

**Database changes:** None (reuses existing `alerts`, `dedup_key`, `observations`).

**Dependencies:** Snort 3 (separate process, not a Python pip dependency), libpcap/DAQ at runtime. Python side needs no new packages (uses stdlib `json`/`subprocess`).

**External tools:** Snort 3 (GPL-2.0, separate process).

**Security implications:** No automatic blocking (Snort alerts are detection-only; remediation still requires REQUEST → CONFIRM → EXECUTE → AUDIT). Capture requires `CAP_NET_RAW` — confined to the Snort process, not the app. JSON output parsed defensively (no shell, no eval).

**Testing strategy:** Unit tests for normalization/dedup/malformed input; integration tests with recorded Snort JSON fixtures; PCAP replay where Snort is available; no live network testing.

**Acceptance criteria:**
- Snort JSON alerts parse and normalize correctly.
- Normalized alerts reach `AlertPipeline` and are stored in SQLite.
- Dedup/cooldown applies to Snort-sourced alerts.
- Snort status endpoint returns version/rule count/last alert.
- Snort disabled by default; opt-in via settings.
- Unit + integration tests pass without Snort installed (graceful degradation).

**Estimated complexity:** Medium-high.

**Rollback:** Remove `SENTRYPI_SNORT_ENABLED` flag and adapter; no database schema change.

**Dependencies on earlier phases:** Phase 0 (trustworthy baseline, test infrastructure).

---

## Phase 2 — Production security and serving — **P0** — 2–3 weeks

**Objective:** Make LAN management safe and production-grade without replacing Flask.

**Features:**
1. Reverse proxy (Caddy or nginx) with TLS + HSTS; app stays on loopback.
2. Run under gunicorn (gthread/gevent) or waitress; validate SSE/Socket.IO concurrency.
3. Browser auth via HttpOnly/SameSite cookies or short-lived SSE ticket; no JWT in URLs.
4. Encrypt TOTP secrets with an external key.
5. Shared rate limiting (Redis) or proxy-level limits; replace in-memory limiter.
6. Tighten `_same_origin()` for browser mutations.
7. Redact tokens from logs.

**Existing code affected:** `app.py`, `api/auth.py`, `api/events.py`, `web/static/app.js`, `requirements.txt`, `pyproject.toml`, `.github/workflows/ci.yml`.

**New files:** Reverse-proxy config example (`deploy/proxy/`), Redis cache backend (if chosen) in `storage/cache.py`.

**Database changes:** None.

**Dependencies:** Caddy/nginx, Redis (optional), key store for TOTP encryption.

**Security implications:** TLS, token theft mitigation, CSRF, secret storage, dependency supply chain.

**Testing strategy:** TLS integration; cookie/SSE auth; CSRF/origin tests; multi-worker rate-limit test; pip-audit; secret encryption round-trip.

**Acceptance criteria:** No cleartext management traffic; no JWT in URLs; TOTP secrets encrypted at rest; auth/API integration tests green; dependency audit clean or triaged.

**Estimated complexity:** Medium.

---

## Phase 3 — Raspberry Pi 5 hardware validation — **P0** — 3–4 weeks

**Objective:** Prove the appliance works on the target hardware.

**Features:**
1. Netns lab scripts (`scripts/lab/up.sh`, `down.sh`, `gen_dns_burst.py`) + lab bundle coverage.
2. Real HAL validation: bridge create/verify/rollback, nft apply/block/rate-limit, dnsmasq reload, health/thermal, helper socket.
3. AP mode (hostapd + dnsmasq captive portal) or explicit removal of Scenario B (`hal/real/drivers.py:525-533`).
4. OS dependency checks/install in `install.sh`; persist bridge/NetworkManager config.
5. `systemd-analyze verify` for both units.
6. Throughput, CPU, temperature, packet-loss, power-loss recovery tests.

**Existing code affected:** `hal/lab/`, `hal/real/drivers.py`, `deploy/sentrypi_helper.py`, `deploy/systemd/`, `deploy/install.sh`, `config/hardware.pi5.yaml`.

**New files:** `scripts/lab/*`, `docs/hardware-results.md`.

**Database changes:** None.

**Dependencies:** Raspberry Pi 5 16 GB, official PSU, active cooler, NVMe HAT, USB GbE adapter, USB Wi-Fi dongle.

**Security implications:** Helper privilege boundary; fragile-device guard; network isolation; physical security; LUKS decision.

**Testing strategy:** HIL-01…14; 72-hour soak; power-loss; thermal; throughput; bridge rollback; nft syntax/runtime; helper peer-UID.

**Acceptance criteria:** All HIL pass; bridge recovers from failure; capture works on `br0`; no thermal throttling under expected load; documented throughput/latency; clean-install succeeds on Pi OS.

**Estimated complexity:** High (requires hardware).

---

## Phase 4 — Detection depth and open-source integration — **P1** — 4–6 weeks

**Objective:** Layered detection without replacing the rules engine.

**Features:**
1. Zeek (optional) for DNS/HTTP/TLS/conn logs — log tailing → aggregator.
2. Nmap/arp-scan active discovery gated by `FragileClassifier` and explicit consent.
3. CrowdSec / OTX / AbuseIPDB enrichment with private-IP egress blocking and consent.
4. Pi-hole or AdGuard Home DNS visibility as optional sidecar.
5. PCAP retention and replay tests.

**Existing code affected:** `services/capture/aggregator.py`, `services/discovery/registry.py`, `services/feeds/manager.py`, `services/vulnscan/scanner.py`, `config/`, `deploy/`.

**New files:** Optional service adapters under `services/`.

**Database changes:** None (reuses existing feeds/alerts tables).

**Dependencies:** Zeek, Nmap, arp-scan, CrowdSec, OTX/AbuseIPDB keys, Pi-hole/AdGuard (optional).

**Security implications:** License separation (sidecars); no auto-block; egress allow-list; scan consent; fragile-device guard.

**Testing strategy:** PCAP replay; truncated EVE/log handling; scan-guard tests; false-positive suite; resource soak.

**Acceptance criteria:** External alerts appear in the feed with correct dedup/cooldown; no fragile device scanned; Pi 5 within thermal/CPU budget.

**Estimated complexity:** Medium-high.

---

## Phase 5 — Operations, release, and recovery — **P1** — 3–4 weeks

**Objective:** Maintainable appliance after installation.

**Features:**
1. Signed release manifests/archives; align OTA asset names (`sentrypi.tar.gz` contract); A/B or rollback.
2. Backup/restore for SQLite, settings, keys, audit chain.
3. Prometheus metrics + structured JSON logs.
4. Time-sync/NTP configuration and monitoring.
5. `INSTALL`, `RECOVERY`, `MAINTENANCE`, `LIMITATIONS`, `CHANGELOG`.
6. Restore-to-fresh-NVMe test.

**Existing code affected:** `services/ota/updater.py`, `.github/workflows/release.yml`, `deploy/`, `storage/`, `services/health/monitor.py`, `docs/`.

**New files:** Backup/restore utility, metrics exporter, runbooks.

**Database changes:** None.

**Dependencies:** Offline signing key, backup target, Prometheus/node_exporter, NTP.

**Security implications:** Signing-key custody; encrypted backups; restore integrity; no secrets in backups; signed update verification.

**Testing strategy:** Signed update success; bad-signature rejection; rollback; backup/restore; audit-chain verification after restore; metrics endpoint; clock-skew.

**Acceptance criteria:** Signed update installs and rolls back on Pi; fresh appliance restores from backup with audit chain intact; dashboards show health/capture/alert metrics; runbooks complete.

**Estimated complexity:** Medium.

---

## Phase 6 — Product hardening and release candidate — **P2** — 3–4 weeks

**Objective:** Quality gates before release candidate.

**Features:**
1. Playwright e2e for login, dashboard, Layman/Pro, device drawer, remediation confirm.
2. axe-core accessibility; offline/resilience tests.
3. Performance tests for API, SSE, capture.
4. `pip-audit`, SAST, SBOM, dependency lock enforcement in CI.
5. Clean-VM installer test; `systemd-analyze verify`.
6. Finalize onboarding Scenario B or remove from product surface.

**Existing code affected:** `tests/e2e/`, `tests/system/`, `src/sentrypi/web/`, `deploy/install.sh`, `.github/workflows/ci.yml`, `docs/`.

**New files:** E2e suite, system tests, CI security jobs.

**Database changes:** None.

**Dependencies:** Playwright, axe-core, clean Debian/Pi VM.

**Security implications:** XSS/CSP regression; auth/session tests; installer privilege boundaries; secret handling.

**Testing strategy:** E2e critical paths; a11y no critical violations; API latency/throughput; installer on clean VM; dependency audit.

**Acceptance criteria:** E2e green; no critical a11y issues; performance within targets; clean install passes; no high/critical dependency findings untriaged.

**Estimated complexity:** Medium.

---

## Phase 7 — Advanced SIEM/CTI integrations — **P3** — only if scope requires

**Objective:** Optional enterprise-grade integrations off-Pi.

**Features:**
1. Wazuh agent/manager integration for FIM/HIDS.
2. MISP/OpenCTI IOC exchange.
3. Malcolm/Arkime/RITA on x86 sidecar.
4. Greenbone/OpenVAS or Trivy only if vulnerability management becomes a requirement.

**Existing code affected:** `services/feeds/`, `services/vulnscan/`, `deploy/`, `docs/`.

**New files:** Sidecar adapters.

**Database changes:** None.

**Dependencies:** x86 server/VM, Docker/containers, CTI subscriptions, legal review.

**Security implications:** AGPL/GPL obligations; data-sharing consent; credential isolation; network segmentation.

**Testing strategy:** Lab deployment; IOC import/export; sidecar failure isolation; no Pi resource regression.

**Acceptance criteria:** Integrations run off-Pi or within measured Pi limits; data-sharing explicit/documented; licenses reviewed.

**Estimated complexity:** High (operational, not code).

---

## Tasks explicitly NOT recommended

| Task | Reason |
|---|---|
| Add Suricata alongside Snort | Duplicates IDS pipeline; doubles Pi resource use; master prompt prohibits adding both merely to increase tool count |
| Bundle GPL binaries in the MIT Python package | Licensing conflict; keep sidecars separate |
| Enable IDS by default on Pi 5 | Resource risk; opt-in only |
| Trivy vulnerability scanning | No container footprint in SentryPi; not applicable |
| Malcolm / Arkime / RITA on Pi | Too heavy; x86 sidecars only |
| Rewrite backend in another language | Violates "preserve Python/Flask" rule; no demonstrated architectural problem |
| Add Next.js / build step to frontend | Build-free static bundle is intentional (`app.py:9-14`) |

---

## Dependencies between phases

- Phase 0 → Phase 1: test infrastructure and baseline trust required before adding Snort tests.
- Phase 0 → Phase 2: production security needs stable auth/API surface.
- Phase 1 → Phase 4: Snort adapter pattern informs Zeek/feed adapters.
- Phase 2 → Phase 3: TLS/prod serving should be validated before Pi hardware sign-off.
- Phase 3 → Phase 4: Pi resource budget must be known before adding more daemons.

## Approval checkpoint

Before Phase 0 implementation begins, confirm:
1. The reference report (master prompt Step 4) is supplied or explicitly deferred.
2. Snort 3 is accepted as the IDS engine (Suricata not added concurrently).
3. Phase 0 fix list is approved.
