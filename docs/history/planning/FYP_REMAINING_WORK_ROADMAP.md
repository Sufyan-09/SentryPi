# SentryPi — FYP Remaining Work Roadmap

## Overview
This roadmap identifies all remaining work items to bring SentryPi to full FYP-1 compliance, organized by dependency, priority, and estimated effort. Items are separated into software implementation, security hardening, hardware deployment, AI/ML validation, UX evaluation, and final academic experiments.

**Explicitly deferred items (NOT to be started per task rules):**
- B. Seven-day AI training and contamination guard
- C. Local Qwen2.5/llama.cpp inference
- A. Physical Raspberry Pi 5 hardware validation

---

## P0 — Immediate (Before Demonstration; 1 Week)

### Objective: Remove demonstrable blockers before project demonstration

| # | Task | Related Defect | Effort | Dependencies |
|---|---|---|---|---|
| 1 | Fix Layman mode metadata leakage (D-01) | D-01: MAC/IP/hostname/vendor/model/services leak in Layman mode | 1 day | Requires `routes.py` PRO_KEYS review; `core/models.py:83-109` `Device.to_dict()` review |
| 2 | Fix OTA asset naming mismatch (D-07) | D-07: Updater expects `sentrypi.tar.gz`; release produces `sentrypi-<ver>-appliance.tar.gz` | 1 day | Requires `services/ota/updater.py` and `release.yml` coordination |
| 3 | Fix predictable ntfy topic (D-12) | D-12: Fixed salt used for ntfy topic generation | 1 day | `services/notify/ntfy.py:316-320` — replace salt with `secrets.token_hex(16)` |
| 4 | Create OpenAPI contract (DEC-08) | No `docs/openapi.yaml` | 2-3 days | Define all 42 route schemas; request/response examples; error responses |
| 5 | Add dependency lockfile (D-14) | No SBOM/lockfile/pip-audit | 1 day | `pip-compile requirements.txt.in > requirements.txt`; update CI |

**P0 Total: ~5-7 days of focused work**

---

## P1 — Short-term (1-2 Weeks)

### Objective: Address secondary gaps; improve robustness and completeness

| # | Task | Related Defect/Area | Effort | Dependencies |
|---|---|---|---|---|
| 1 | Add rate limiting persistence (D-19) | In-memory rate limiter (`app.py:195` `storage_uri="memory://"`) | 2-3 days | Choose: Redis (external) or disk-based SQLite storage |
| 2 | Address TOTP secrets plaintext (D-11) | `001_initial.sql:124`; `auth.py:345-346` | 2-3 days | Document as existing; evaluate migration path to encrypted storage |
| 3 | Complete DNS blocking helper consistency | D-17: dns_block documentation/code conflict | 2-3 days | Verify `service.py:37` and helper `dns.block` alignment |
| 4 | Implement WhatsApp fallback more robustly | O9: WhatsApp Business Cloud not configured | 3-4 days | API keys required; ensure fallback logic is complete |
| 4 | Add 24-hour learning period timer | O2: Grace period not active timer | 3-4 days | Add timer mechanism to discovery registry |
| 5 | Complete AP onboarding mode | D-16: `hal/real/drivers.py:525-533` raises HalUnavailable | 3-5 days | Requires HAL driver completion; AP mode software workflow |
| 6 | Implement automatic connectivity recovery | Onboarding/resilience | 3-5 days | Watchdog + bridge recovery logic |
| 7 | Create feature map and data flow diagrams | Documentation consistency | 2-3 days | Update `docs/PLATFORM_ARCHITECTURE_AND_DATA_FLOW.md` |

**P1 Total: ~15-25 days of focused work**

---

## P2 — Medium-term (2-4 Weeks)

### Objective: Complete remaining software requirements; enhance user experience

| # | Task | Area | Effort | Dependencies |
|---|---|---|---|---|
| 1 | Implement Layman/Pro mode privacy hardening | O5: D-01 metadata leakage | 3-5 days | Ensure no MAC/IP/hostname in Layman mode; verify all pages |
| 2 | Add comprehensive recovery instructions | O10: Onboarding gaps | 3-5 days | Guided recovery for bridge failure, OTA failure, detection reset |
| 3 | Implement seven-day CVE cache using existing storage | O4: Vulnerability caching | 2-3 days | Use SQLite; no Redis needed (already architected) |
| 4 | Add detailed incident investigation UI | O5: Incidents page | 3-5 days | Timeline, evidence, audit records, remediation links |
| 5 | Implement MITRE mapping for additional IoT techniques | O10: Mapping gaps | 3-5 days | Extend `config/mitre_map.yaml`; add evidence where supported |
| 5 | Add notification delivery confirmation | O9: Provider status | 2-3 days | ntfy topic state tracking; basic delivery status |
| 7 | Add weekend/holiday handling to anomaly model | O7: Feature enhancement | 2-3 days | Feature flag; optional date exclusion |
| 8 | Create OpenAPI contract (carry forward from P0) | DEC-08 | 3-5 days | Comprehensive API specification |

**P2 Total: ~18-30 days of focused work**

---

## P3 — Long-term (Beyond Phase 5; requires hardware/approval)

### Objective: Complete remaining FYP requirements; production deployment

| # | Task | Area | Effort | Dependencies |
|---|---|---|---|---|
| 1 | Physical Raspberry Pi 5 hardware validation | A: HIL-01 through HIL-14; O1-O10 hardware targets | N/A (hardware required) | Pi 5 unit; test environment; network topology |
| 2 | Seven-day AI training and contamination guard | B: AD-01 through AD-10 | N/A (deferred per task B) | Separate project; not started per task rules |
| 3 | Local Qwen2.5/llama.cpp inference | C: LL-01 through LL-10 | N/A (deferred per task C) | GGUF models; llama.cpp; INT4 benchmarking |
| 4 | HTTPS/TLS deployment | Security: D-09; C-9 open | Significant | CA certificate generation; nginx/proxy termination; cert renewal |
| 5 | LUKS NVMe encryption validation | Resilience: hardware | Significant | Linux hardware; LUKS setup; recovery testing |
| 6 | Full e2e and a11y testing | Quality: no Playwright/axe | Significant | Playwright setup; axe-core; screen reader testing |
| 7 | Production deployment (waitress/gunicorn) | P0: D-08; architecture | Significant | WSGI server config; systemd units; domain/SSL |
| 8 | Release signing with GPG keys | OTA: unsigned rejection | Significant | GPG key generation; release.yml signing; updater verification |
| 9 | Full dependency SBOM/SAST/pip-audit | Quality: D-14 | Moderate | `pip-compile`; `bandit`; `safety`; SBOM generation |
| 9 | Create INSTALL/RECOVERY/MAINTENANCE/CHANGELOG docs | Documentation: D-33 | Moderate | Operator runbooks; recovery procedures; change tracking |

**P3 Total: Significant effort; requires hardware, approval, or separate project**

---

## Dependency-Aware Ordering

### Critical Path (must complete in order):

1. **P0 Item 1**: Fix Layman leakage (D-01) → enables honest demonstration
2. **P0 Item 2**: Fix OTA naming (D-07) → restores update workflow
3. **P0 Item 3**: Fix ntfy topic (D-12) → improves security hygiene
4. **P0 Item 4**: OpenAPI contract (DEC-08) → documents API for consumers
5. **P1 Item 1**: Rate limiting persistence (D-19) → production readiness
6. **P1 Item 2**: TOTP secrets (D-11) → security hygiene
7. **P1 Item 3**: DNS blocking (D-17) → remediation completeness
8. **P1 Item 5**: AP onboarding (D-16) → onboarding completeness
9. **P2 Item 1**: Layman privacy hardening (D-01 continuation) → user trust
10. **P2 Item 4**: Incident investigation (O5 enhancement) → analyst experience

### Parallelizable Groups (can work on simultaneously):

- **Group A**: P0 Items 1-5 (all require source code changes, no hardware)
- **Group B**: P1 Items 3-5 (all software; ntfy, DNS, AP mode)
- **Group C**: P2 Items 1, 4, 5 (all UI/UX; no hardware needed)
- **Group D**: P3 Items 6-8 (all require production deployment decisions)

### Completed Items (verified, no further work needed):

- ✅ Phase 5 backup and restore (all functionality verified, 491 tests pass)
- ✅ 21 static detection rules (all verified with scenario replay)
- ✅ MITRE threat mapping (21 rules mapped; unmapped when no justification)
- ✅ Snort 3 integration (preserved; Snort replaced Suricata)
- ✅ Anomaly detection core (Isolation Forest; feature extraction; prediction)
- ✅ Dual-mode dashboard (Layman/Pro; 13/15 pages connected to data)
- ✅ Two-phase remediation (confirm+execute+audit+rollback)
- ✅ Audit chain preservation (verify_audit_chain: first-row zeros, hash chain)
- ✅ AES-256-GCM encryption (optional; key external to archive)
- ✅ Retention policy (optional retention_days)
- ✅ Pre-restore safety backup (automatic before every restore)
- ✅ Staged restore workflow (11-step; temporary DB; atomic replacement)
- ✅ Consent gate (T-OB-01 passes in API)
- ✅ Detection pipeline (aggregator → normalized detection → AlertPipeline)
- ✅ 13/15 dashboard pages connected to real backend data
- ✅ nmap adapter with consent gate and FragileClassifier guard
- ✅ Shodan off by default; NVD client present
- ✅ LLM template-based explanations (21 rules; structured output)
- ✅ Two positive test + one negative test per rule (where possible)
- ✅ Scenario replay (8 scenarios; count-based assertions pass)

---

## Milestone Summary

| Milestone | Target | Status |
|---|---|---|
| P0 Complete (Demonstration-Ready) | Before demo | 5-7 days work |
| P1 Complete (Robustness-Enhanced) | 2 weeks | 15-25 days work |
| P2 Complete (Feature-Complete) | 4 weeks | 18-30 days work |
| P3 Complete (FYP-Full Compliance) | Hardware+project | Pi 5 + deferred items |

**Final assessment:** After P0 completion, SentryPi can be honestly demonstrated as a functional software product meeting the majority of FYP mandatories. After P2, the software implementation is feature-complete excluding the three explicitly deferred areas. Full FYP compliance requires Pi 5 hardware and resolution of the deferred AI/ML training requirements in a separate project.

*Roadmap generated: 2026-12-06. All items traceable to documented defects (D-01 through D-21) and FYP requirements. No existing feature has been removed. Deferred items explicitly noted.*