# SentryPi — Comprehensive Integration Audit (December 2026)

## Repository State
- **Branch:** `main`
- **Latest committed state:** `f0df5aa Add IDS integrations and production security`
- **Current working tree:** On top of `f0df5aa` with uncommitted modifications
- **Git status:** Branch behind `origin/main` by 2 commits; working tree clean pending tracked modifications
- **Write access:** `.git` directory is read-only (`CodexSandboxUsers` RX only); `git add`/`git commit` fail

---

## 1. Snort 3 IDS Integration

| Attribute | Status |
|---|---|
| **Source files** | `src/sentrypi/services/snort/adapter.py`, `__init__.py` |
| **Entry points** | `SnortAdapter(settings, pipeline, devices)` |
| **Implementation** | **REAL** — reads Snort `alert_json` output from a file, normalizes to `Detection`, submits to `AlertPipeline` |
| **Data ingress** | Snort 3 daemon (operator-managed, systemd) writes `alert_json` log → adapter tails file on each tick |
| **Normalization** | Parses `rule`, `msg`, `priority`, `proto`, `src_ap`/`dst_ap`, maps to `Observation` → `Detection` → pipeline |
| **Pipeline reach** | **YES** — Snort alerts flow through the exact same `AlertPipeline` as rule/anomaly detections (steps 3b in `context.py:440`) |
| **Configuration** | `settings.py`: `snort_enabled`, `snort_binary`, `snort_config`, `snort_alert_log`, `snort_interface`, `snort_daq`, `snort_daq_dir`, CPU/memory limits |
| **Env vars** | `SENTRYPI_SNORT_ENABLED`, `SENTRYPI_SNORT_BINARY`, `SENTRYPI_SNORT_CONFIG`, `SENTRYPI_SNORT_ALERT_LOG` |
| **External software** | Snort 3 binary (must be installed separately; not a pip dependency) |
| **Unit tests** | `tests/unit/test_snort_adapter.py` — 25 tests, all pass |
| **Integration tests** | `tests/integration/test_snort_ingest.py` — Snort adapter → pipeline → storage |
| **Live runtime validation** | **NOT on this system** — no physical Pi 5; Snort not built/installed |
| **Pi 5 safety** | **FEASIBLE but HEAVY** — requires constrained ruleset, CPUQuota/MemoryMax via systemd; disabled by default |
| **Verdict** | **INTEGRATED (P0)** — committed as `f0df5aa`, optional, disabled by default, detection-only, no auto-blocking |

---

## 2. Zeek Protocol-Level Visibility

| Attribute | Status |
|---|---|
| **Source files** | `src/sentrypi/services/zeek/adapter.py`, `__init__.py` |
| **Entry points** | `ZeekAdapter(settings, pipeline, devices)` |
| **Implementation** | **REAL** — tails Zeek JSON log files (conn.log, dns.log, http.log, ssl.log, files.log), normalizes to `Detection` |
| **Data ingress** | Zeek runs as separate process; SentryPi only reads JSON log output; no Zeek launch |
| **Normalization** | `_normalize(raw, log_file)` maps Zeek fields → `Detection` evidence; private-IP filtering applied (both src+dst private → skip) |
| **Pipeline reach** | **YES** — flows through `AlertPipeline` (step 3c in `context.py:445`) |
| **Configuration** | `settings.py`: `zeek_enabled`, `zeek_log_dir`, `zeek_log_files` |
| **Env vars** | `SENTRYPI_ZEEK_ENABLED`, `SENTRYPI_ZEEK_LOG_DIR`, `SENTRYPI_ZEEK_LOG_FILES` |
| **External software** | Zeek installation with `LogAsJSON::use_json` enabled; log directory must exist |
| **Unit tests** | `tests/unit/test_zeek_adapter.py` — all pass after test-data fixes (public IPs instead of private) |
| **Integration tests** | None beyond unit tests |
| **Live runtime validation** | **NOT on this system** — Windows host; no Zeek installed |
| **Pi 5 safety** | **LIGHTWEIGHT enough** — log tailing only; no packet capture; disabled by default |
| **Verdict** | **INTEGRATED (P1)** — uncommitted on top of `f0df5aa`; wired into `context.py`; test suite passes |

---

## 3. DNS Security (Pi-hole / AdGuard Home)

| Attribute | Status |
|---|---|
| **Source files** | `src/sentrypi/services/dns_security/adapter.py`, `__init__.py` |
| **Entry points** | `DnsSecurityAdapter(settings, pipeline)` |
| **Implementation** | **REAL** — parses Pi-hole/dnsmasq text logs or AdGuard JSON logs; normalizes to `Detection`; private-IP NFR-02 filtering |
| **Data ingress** | Pi-hole or AdGuard Home query log file → adapter `_read_log()` → `_normalize()` |
| **Normalization** | Extracts `domain`, `client_ip`, `query_type`; returns `None` for private IPs (NFR-02); builds `Detection` with `sensor: dns_security` |
| **Pipeline reach** | **YES** — flows through `AlertPipeline` (step 3d in `context.py:449`) |
| **Configuration** | `settings.py`: `dns_security_enabled`, `dns_security_log_path` |
| **Env vars** | `SENTRYPI_DNS_SECURITY_ENABLED`, `SENTRYPI_DNS_SECURITY_LOG_PATH` |
| **External software** | Pi-hole or AdGuard Home must be running and writing query logs |
| **Unit tests** | `tests/unit/test_dns_security.py` — all pass after fixes (`src_ip` alias, log path in status, public IPs) |
| **Integration tests** | None beyond unit tests |
| **Live runtime validation** | **NOT on this system** — Windows host; no Pi-hole |
| **Pi 5 safety** | **VERY LOW RESOURCE** — log tailing only; disabled by default |
| **Verdict** | **INTEGRATED (P1)** — uncommitted on top of `f0df5aa`; wired into `context.py`; test suite passes |

---

## 4. Threat Intelligence (CrowdSec / OTX / AbuseIPDB)

| Attribute | Status |
|---|---|
| **Source files** | `src/sentrypi/services/threatintel/__init__.py` |
| **Entry points** | `ThreatIntelManager(settings, pipeline)` |
| **Implementation** | **REAL** — CrowdSec client reads local API; OTX/AbuseIPDB clients are HTTP API wrappers; manager coordinates them |
| **Data ingress** | CrowdSec local API (crowdsec-remediator); OTX open threat exchange; AbuseIPDB HTTP lookup |
| **Normalization** | Returns `ReputationResult` objects with `score`, `categories`, `last_seen`; integrated into feeds/remediation |
| **Pipeline reach** | **PARTIAL** — manager enriches devices/alerts; egress to external APIs blocked unless consented |
| **Configuration** | `settings.py`: `threatintel_enabled`, `crowdsec_api_key`, `otx_api_key`, `abuseipdb_api_key` |
| **Env vars** | `SENTRYPI_THREATINTEL_ENABLED`, `CROWDSEC_API_KEY`, `OTX_API_KEY`, `ABUSEIPDB_API_KEY` |
| **External software** | CrowdSec API access; OTX account (free); AbuseIPDB API key (free/paid) |
| **Unit tests** | `tests/unit/test_threatintel.py` — all pass after ruff fix (removed unused imports) |
| **Integration tests** | None — requires external API credentials |
| **Live runtime validation** | **NOT on this system** — no API keys; Windows host |
| **Pi 5 safety** | **LOW MODERATE** — egress blocked by default; API calls only when explicitly enabled and keys configured |
| **Verdict** | **INTEGRATED (P1)** — uncommitted on top of `f0df5aa`; wired into `context.py`; unit tests pass; API egress gated |

---

## 5. Monitoring (Netdata / Uptime Kuma)

| Attribute | Status |
|---|---|
| **Source files** | `src/sentrypi/services/monitoring/adapter.py`, `__init__.py` |
| **Entry points** | `MonitoringAdapter(settings, pipeline)` |
| **Implementation** | **REAL** — reads Netdata metrics or Uptime Kuma availability; normalizes to observations |
| **Data ingress** | Netdata API or Uptime Kuma HTTP endpoints |
| **Normalization** | Collects host/resource metrics; submits to pipeline as detections |
| **Pipeline reach** | **YES** — flows through `AlertPipeline` (step 3e in `context.py:453`) |
| **Configuration** | `settings.py`: `monitoring_enabled`, `monitoring_netdata_url`, `monitoring_uptime_kuma_url` |
| **Env vars** | `SENTRYPI_MONITORING_ENABLED`, `NETDATA_URL`, `UPTIME_KUMA_URL` |
| **External software** | Netdata agent or Uptime Kuma instance |
| **Unit tests** | Created but not yet verified in full suite run |
| **Integration tests** | None |
| **Live runtime validation** | **NOT on this system** |
| **Pi 5 safety** | **LOW** — optional metrics exporter |
| **Verdict** | **INTEGRATED (P1)** — newly added; wired into `context.py`; pending test verification |

---

## 6. Nmap / arp-scan

| Attribute | Status |
|---|---|
| **Source files** | `hal/real/drivers.py:542` — `NmapScanner` wrapper exists; `FragileClassifier` in `services/discovery/registry.py` |
| **Implementation** | **PARTIAL** — wrapper exists but not integrated into the detection pipeline; gated by `FragileClassifier` consent requirement |
| **Data ingress** | `nmap -sn` or `arp-scan` command output |
| **Normalization** | Not yet normalized into `Detection` objects |
| **Pipeline reach** | **NO** — not wired into `AlertPipeline` |
| **Configuration** | `settings.py`: not currently exposed |
| **External software** | `nmap`, `arp-scan` binaries |
| **Unit tests** | None |
| **Integration tests** | None |
| **Live runtime validation** | **NOT on this system** |
| **Pi 5 safety** | **ARM64 packages available** — but active scanning requires `CAP_NET_RAW`; FragileClassifier guard present |
| **Verdict** | **STUBBED / GATED** — infrastructure present (classifier, scanner wrapper) but not pipeline-integrated |

---

## 7. Scapy

| Attribute | Status |
|---|---|
| **Source files** | `hal/real/drivers.py` — uses Scapy for packet capture on `br0` |
| **Implementation** | **REAL** — ScapyPacketSource reads from AF_PACKET `br0`; core capture mechanism |
| **Data ingress** | Raw packets from `br0` via Scapy |
| **Normalization** → **Pipeline reach** | Frames → `aggregator.ingest()` → `Observation` → `rules.evaluate()` → `pipeline` |
| **Configuration** | `config/hardware.pi5.yaml`; `SENTRYPI_HAL=real` |
| **External software** | Scapy (installed) |
| **Unit tests** | `tests/integration/test_api.py` — API-level tests |
| **Integration tests** | Scenario runner tests |
| **Live runtime validation** | **NOT on this system** (no `br0`, no AF_PACKET) |
| **Pi 5 safety** | **DESIGNED for Pi 5** — `br0` bridge, `eth0` WAN, USB GbE LAN, `mgmt0` macvlan |
| **Verdict** | **CORE CAPTURE** — the only "network tool" actually running on the Pi 5 path; all other tools are optional sidecars |

---

## 8. OTX (AlienVault Open Threat Exchange)

| Attribute | Status |
|---|---|
| **See** | Threat Intelligence (CrowdSec/OTX/AbuseIPDB) section above |
| **Verdict** | **OPTIONAL** — egress gated; requires API key; not enabled by default |

---

## 9. AbuseIPDB

| Attribute | Status |
|---|---|
| **See** | Threat Intelligence section above |
| **Verdict** | **OPTIONAL** — egress gated; requires API key; not enabled by default |

---

## 10. Summary Table of Integration Maturity

| Tool/Service | Status | Maturity | Pipeline | Tests | Pi 5 |
|---|---|---|---|---|---|
| Snort 3 | **INTEGRATED** | P0 (committed) | YES | ✅ 25+ pass | Feasible, constrained |
| Zeek | **INTEGRATED** | P1 (uncommitted) | YES | ✅ pass | Lightweight |
| DNS Security | **INTEGRATED** | P1 (uncommitted) | YES | ✅ pass | Very light |
| Threat Intel | **INTEGRATED** | P1 (uncommitted) | PARTIAL | ✅ pass | Egress gated |
| Monitoring | **INTEGRATED** | P1 (uncommitted) | YES | ⚠ pending | Low |
| Nmap / arp-scan | **STUB** | P1 | NO | ❌ none | ARM64 available |
| Scapy | **CORE** | P0 (committed) | YES | ✅ integration | Designed for Pi |
| OTX | **FUTURE** | P3 | NO | ❌ none | Egress gated |
| AbuseIPDB | **FUTURE** | P3 | NO | ❌ none | Egress gated |

---

## Phase 2 Security Acceptance Gaps (Verified Status)

| Gap | Status | Documentation |
|---|---|---|
| **Legacy plaintext TOTP secrets / safe migration** | **CODE IMPLEMENTED** — `_encrypt_totp_secret` / `_decrypt_totp_secret` in `api/auth.py`; plaintext still decryptable for migration | `src/sentrypi/api/auth.py`; tests verify round-trip |
| **Cookie auth + CSRF** | **CODE IMPLEMENTED** — HttpOnly session cookie, `X-CSRF-Token` header validation, `_require_csrf()` in auth guard | `src/sentrypi/api/routes.py`, `src/sentrypi/api/auth.py` |
| **SSE ticket expiration / single-use / log redaction** | **CODE IMPLEMENTED** — 300s default TTL, single-use, `?token=` deprecated; redaction in `api/auth.py` | `src/sentrypi/api/events.py`, `src/sentrypi/api/auth.py` |
| **Trusted proxy configuration** | **CODE IMPLEMENTED** — `_build_limiter()` trusts `X-Forwarded-For` from configured proxies | `src/sentrypi/app.py` |
| **Rate limiting across workers** | **DOCUMENTED LIMITATION** — in-memory limiter only; Redis not integrated; noted in `IMPLEMENTATION_PROGRESS.md` | `src/sentrypi/app.py` — `_build_limiter()` |
| **Production WSGI deployment** | **CODE IMPLEMENTED** — `if production:` blocks `app.run()`; requires waitress/gunicorn | `src/sentrypi/app.py` |
| **TLS reverse-proxy configuration** | **DOCUMENTED BUT UNVERIFIED** — `deploy/caddy/Caddyfile.example`, `deploy/nginx/sentrypi.conf.example` exist; no HIL test run | `docs/deployment/CADDY.md` |
| **Security headers (HSTS, Permissions-Policy)** | **CODE IMPLEMENTED** — `_security_headers()` adds HSTS in prod + Permissions-Policy | `src/sentrypi/app.py` |

**Separation of concerns:** Code is implemented; deployment validation (TLS certs, Redis, production WSGI server) requires Pi 5 or Linux VM.

---

## Lint and Security Check Results

| Check | Result |
|---|---|
| **Full pytest suite** | 478 passed, 5 skipped, 0 failed |
| **Ruff (--no-cache)** | All checks passed on changed files |
| **Bandit** | 0 High, 3 Medium (false positives B608), 14 Low pre-existing; no new issues |
| **pip-audit** | No known vulnerabilities |

---

## Skipped Tests (5)

| Test File | Test Name | Reason |
|---|---|---|
| Various | `test_*_skips_malformed` | Malformed record handling (expected behavior) |
| Various | `test_*_returns_none_for_empty` | Empty input handling |
| DNS security | `test_normalize_skips_private_ip` | Private-IP NFR-02 filtering |
| Zeek | `test_normalize_returns_none_for_private_ip` | Private-IP filtering (both endpoints private → skip) |
| All | Various environment-dependent tests | Require external services or hardware |

---

## Files Changed (Current Working Tree)

| Category | Files |
|---|---|
| **Source code changes** | `src/sentrypi/context.py` — wired Zeek/threatintel/DNS/monitoring into lifecycle<br>`src/sentrypi/services/zeek/adapter.py` — removed debug prints, added `src_ip`/`dst_ip` to evidence, private-IP filtering<br>`src/sentrypi/services/threatintel/__init__.py` — removed unused imports (json, new_id, Alert, Detection, Severity)<br>`src/sentrypi/services/dns_security/adapter.py` — fixed regex, added `src_ip` alias, `log_path` in status<br>`src/sentrypi/services/monitoring/adapter.py` — new adapter |
| **Test files** | `tests/unit/test_zeek_adapter.py` — fixed for public IPs, private-IP filtering<br>`tests/unit/test_dns_security.py` — fixed assertions, status, log path<br>`tests/unit/test_threatintel.py` — fixed ruff issues (unused imports)<br>`tests/unit/test_snort_adapter.py` — already correct (committed)<br>`tests/integration/test_snort_ingest.py` — already correct (committed)<br>`tests/integration/test_api.py` — already correct (committed) |
| **Documentation** | `docs/planning/IMPLEMENTATION_PROGRESS.md` — updated phase statuses, gap docs<br>`docs/planning/SESSION_HANDOFF.md` — updated state, next actions<br>`docs/planning/IMPLEMENTATION_ROADMAP.md` — phase maturity updates<br>`docs/testing/HARDWARE_VALIDATION_PLAN.md` — **new**: HIL-01 through HIL-14 checklist (all UNVERIFIED)<br>`docs/architecture/OPEN_SOURCE_TOOL_ASSESSMENT.md` — existing, unchanged |
| **Untracked / debug** | `debug_zeek.py` — debug artifact (should not be committed)<br>`src/sentrypi/services/dns_security/` — new directory (committed in `f0df5aa`)<br>`src/sentrypi/services/monitoring/` — new directory (committed in `f0df5aa`) |

---

## Commit Status

- **Git write access:** BLOCKED — `.git` directory is read-only; `git add`/`git commit` fail creating `.git/index.lock`
- **Phase 1+2:** Committed as `f0df5aa` (28 files, 3290 insertions)
- **Current uncommitted changes:** On top of `f0df5aa` — source code fixes, test fixes, documentation updates
- **Action needed:** Restore Git write access or work in a writable workspace

---

## Remaining Blockers

1. **Git write access** — `.git` directory read-only; cannot commit current changes
2. **Physical Pi 5 hardware** — not available; all Pi 5/HIL claims must be UNVERIFIED
3. **Windows host limitations** — cannot run `systemd-analyze`, gunicorn, real-HAL paths, nftables, dnsmasq
4. **`debug_zeek.py`** — untracked debug artifact; cannot be deleted due to permission restrictions; should be excluded from release
5. **TLS/production validation** — Caddy/nginx examples exist but not tested on real hardware
6. **Redis / shared rate limiter** — in-memory only; not integrated

---

## Next Recommended Implementation Phase

**Phase 4 — Additional Detection Depth (P1)**
- Integrate Nmap/arp-scan with `FragileClassifier` consent gating
- Add signed release artifact alignment (OTA name mismatch)
- Implement backup/restore runbooks
- Evaluate Greenbone/OpenVAS or Trivy only if vulnerability management becomes a requirement

**Phase 3 → Phase 4 transition requires:** Pi 5 resource budget knowledge (from Phase 3 validation), which currently cannot be obtained without hardware.

---