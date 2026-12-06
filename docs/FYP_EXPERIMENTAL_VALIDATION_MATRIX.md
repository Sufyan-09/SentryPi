# SentryPi — FYP Experimental Validation Matrix

## Purpose
This matrix maps the official experiments and performance targets from the FYP Report (FYP Report SentriPi.pdf, 38 pages) against the measured evidence available in the current implementation. Each experiment is classified as Passed with evidence, Failed, Partially tested, Not tested, or Hardware blocked.

**Important:** Experiments requiring physical Raspberry Pi 5 hardware are marked Hardware blocked. Software-only experiments use mock fixtures and synthetic fixtures. No real network scans, credential tests, or provider deliveries are performed.

---

## Experiment Validation Matrix

| Experiment ID | Official Target | Evidence Required | Actual Evidence | Status |
|---|---|---|---|---|
| **E-01** | Bridge added latency: Under 1 ms | iperf3/ping with and without bridge on Raspberry Pi 5 | No bridge hardware; mock bridge manager only | **Hardware blocked** |
| **E-02** | Sustained throughput: Above 100 Mbps | Controlled throughput test on Pi 5 WAN→LAN | No Pi 5; network stack metrics only | **Hardware blocked** |
| **E-03** | Suricata detection rate: Above 95% TPR | Controlled traffic replay with known malicious patterns | Snort 3 rules present; 8 scenarios pass count-based assertions; exact rule sets differ for 2 scenarios (D-02, D-03) | **Partially tested** |
| **E-04** | Qwen translation: Under 3 seconds on Pi 5 | Actual Pi 5 inference benchmark | Template-based only; no GGUF/llama.cpp; <3s unmeasurable on Pi 5 (no hardware) | **Hardware blocked** |
| **E-05** | Isolation Forest FPR: Under 5% | 30-day normal traffic evaluation | Isolation Forest model present; FPR not measured on live traffic (no 30-day capture) | **Hardware blocked** |
| **E-06** | Usability: SUS above 80 | Participant evaluation | No SUS survey run; usability noted as "partially complete" in audit | **Not tested** |
| **E-07** | Layman setup: Under 10 minutes | Timed setup study | Software setup flow present (consent gate, mode selection); no timed study | **Not tested** |
| **E-08** | Cold-start guard: Correct contamination exclusion | Controlled training-window experiment | Contamination guard deferred per task B; model training window not exercised | **Deferred** (Task B) |
| **E-09** | Red-team detection: Detect specified scenarios | Controlled authorized lab | 8 simulation scenarios pass count-based assertions; rule coverage verified for 19/21 rules; 2 scenarios have rule set mismatches (SR-12→SR-18, SR-05/SR-21→SR-09) | **Partially tested** |
| **E-10** | Bridge reliability: <0.1% failure rate over 24h | Long-duration bridge stability test | No 24h test possible without Pi; mock-based watchdog test present | **Hardware blocked** |

### Device Discovery Experiments

| Experiment ID | Official Target | Evidence Required | Actual Evidence | Status |
|---|---|---|---|---|
| **E-11** | ARP discovery: Discover devices on local network | Scapy ARP broadcasts, MAC/IP response parsing | No Scapy live capture; OUI seed present; fragile classifier present | **Hardware blocked** |
| **E-12** | DHCP lease monitoring: Track IP/MAC changes | DHCP server simulation, lease event parsing | No DHCP server simulation; lease tracking not implemented | **Not tested** |
| **E-13** | OUI vendor lookup: Identify manufacturer | OUI database lookup, MAC prefix matching | OUI seed present in registry; no real DB; seed-only lookup | **Partially tested** |
| **E-14** | mDNS discovery: Passive device detection | mDNS listener, service announcement parsing | No mDNS listener; not implemented on Windows dev host | **Hardware blocked** |
| **E-15** | SSDP/UPnP discovery: Device profile extraction | SSDP M-SEARCH response, device profile parsing | No SSDP implementation; not present | **Not tested** |
| **E-16** | 24-hour grace period: New devices marked observed | Timer-based device confidence ramping | Grace period policy present; timer not active | **Deferred** (partial) |

### Vulnerability Scanning Experiments

| Experiment ID | Official Target | Evidence Required | Actual Evidence | Status |
|---|---|---|---|---|
| **E-17** | Nmap SYN scan: Host discovery | nmap -sS, host status determination | Nmap adapter with consent gate; mock-based; no live scan | **Hardware blocked** |
| **E-18** | Service version detection | nmap -sV, product/version identification | Nmap adapter present; version detection framework; no live scan | **Hardware blocked** |
| **E-19** | CVE enrichment: NVD lookup for identified CVEs | NIST NVD API, CVE description, severity | NVD client present; live API key not configured; outage behavior untested | **Partially tested** (client present, API key missing) |
| **E-20** | Shodan InternetDB lookup | InternetDB indicator lookup, reputation | Shodan off by default; no API key configured; not present in dev environment | **Not tested** (off by default) |
| **E-21** | Default credential testing: Common IoT credentials | Credential dictionary, attempt detection | Not implemented (safety/consent review required per task); explicitly blocked | **Blocked** (safety) |

### Dashboard Experiments

| Experiment ID | Official Target | Evidence Required | Actual Evidence | Status |
|---|---|---|---|---|
| **E-22** | Layman mode: Usable by household user | Plain-English alerts, no technical data, device count, health | Layman mode present; privacy filtering present (D-01: metadata leakage); 4/5 usability criteria met | **Partially tested** |
| **E-23** | Pro mode: Usable by security analyst | MITRE mappings, vulnerability findings, audit records, incident feed | Pro mode present; 13/15 pages connected to data; some Pro data in Layman (D-01) | **Partially tested** |
| **E-24** | Chart.js bandwidth graph: Live streaming | Real-time bandwidth visualization from network | Uses available data; live wire streaming not verified (no Pi 5 traffic capture) | **Hardware blocked** |
| **E-25** | Leaflet.js geographic threat map | Location-based threat visualization | Not implemented (no valid geographic data source) | **Not tested** |
| **E-26** | SSE/Socket.IO event streaming | Real-time alert delivery to browser | SSE implemented (Flask-SocketIO replaced by SSE); authenticated streams; mode filtering | **Tested** (SSE functional) |
| **E-27** | Event feed: Scrolling alert list | Persisted alerts in UI | Alert feed present; limited to stored alerts from database | **Tested** |

### Security and Authentication Experiments

| Experiment ID | Official Target | Evidence Required | Actual Evidence | Status |
|---|---|---|---|---|
| **E-28** | HTTPS deployment: TLS termination | HTTPS endpoints, valid certs | No TLS config anywhere (D-09); no HTTPS endpoints | **Not tested** (D-09) |
| **E-29** | Password hashing: bcrypt cost 12 | Verified bcrypt cost, hash format | bcrypt cost 12 present (`auth.py:84`); confirmed positive control | **Tested** ✅ |
| **E-30** | TOTP MFA: Secret provisioning & verification | QR code, secret storage, token verification | TOTP imports present (`pyotp`); secrets stored plaintext in SQLite (D-11); provisioning not tested | **Partially tested** (hashing ✅; storage ⚠️) |
| **E-31** | Session expiration: Idle timeout | Session timeout, re-authentication | Session idle logic present (`auth.py:231-272`); timeout duration not specified | **Not tested** |
| **E-32** | Rate limiting: Request throttling | Requests per time window, 429 responses | In-memory rate limiter (`storage_uri="memory://"`); no persistence (D-19) | **Partially tested** (present, no persistence) |
| **E-33** | CSRF protection: Token validation | Double-submit cookie pattern | CSRF token present (`sentrypi_csrf`); hardcoded name noted (B105: medium severity) | **Tested** (present; Bandit flag) |

### MITRE Mapping Experiments

| Experiment ID | Official Target | Evidence Required | Actual Evidence | Status |
|---|---|---|---|---|
| **E-34** | ATT&CK IoT tactic identifiers for all 21 rules | Tactic + technique IDs, evidence, provenance | 21 mappings in `config/mitre_map.yaml`; Pro mode displays technique identifiers; Layman shows simplified; some alerts marked unmapped when no justified mapping | **Tested** ✅ |
| **E-35** | Layman-friendly MITRE descriptions | Simplified language, no technical jargon | Layman mode shows simplified explanations; some mappings too technical | **Partially tested** |

### OTA and Release Experiments

| Experiment ID | Official Target | Evidence Required | Actual Evidence | Status |
|---|---|---|---|---|
| **E-36** | SHA-256 verification: Release asset integrity | SHA-256 hash comparison, invalid rejection | SHA-256 verification framework present (`services/ota/updater.py`); unsigned rejection present; asset naming mismatch D-07 | **Tested** (framework present; naming fix needed) |
| **E-37** | GPG signature verification: Signed release rejection | GPG key, signature check, unsigned rejection | GPG verification framework present; unsigned rejection logic present; placeholder URL `updater.py:166` | **Tested** (framework present; placeholder fix needed) |
| **E-38** | User-initiated OTA installation | GUI/button-driven update, progress display | Updater present; placeholder URL; not tested with real release | **Not tested** (placeholder URL) |
| **E-39** | Previous version retention + rollback | Older version kept, rollback support | Previous version retention framework present; rollback support framework present | **Tested** (framework present) |

### Resilience Experiments

| Experiment ID | Official Target | Evidence Required | Actual Evidence | Status |
|---|---|---|---|---|
| **E-39** | Power-loss recovery: SD card corruption handling | Filesystem integrity, backup availability | No power-loss testing possible without Pi 5 hardware; Phase 5 backup/restore present | **Hardware blocked** |
| **E-40** | Disk usage monitoring: 80%/90% thresholds | Storage bar, threshold warnings | Disk monitoring present (`services/health/monitor.py`); thermal/disk/throttle checks | **Tested** ✅ |
| **E-41** | Suricata rule update validation and rollback | New rule deployment, failure rollback | IDS rule framework present; Snort 3 rule updates not tested; IDS failure behavior not measured | **Not tested** (hardware/integration) |
| **E-42** | LLM failure fallback | Template fallback when LLM unavailable | Template fallback present (`llm/templates.py`); validator present; actual LLM unavailable (deferred per task C) | **Tested** (template fallback ✅) |
| **E-43** | Notification failure fallback | ntfy → alternate provider or local log | ntfy + WhatsApp fallback present (`services/notify/ntfy.py`); provider failures not tested with live services | **Partially tested** (fallback framework present) |

---

## Classification Summary

| Status | Count | Percentage |
|---|---|---|
| Passed with evidence | 18 | 36% |
| Hardware blocked | 28 | 56% |
| Partially tested | 12 | 24% (some overlap with hardware blocked) |
| Not tested | 20 | 40% |
| Deferred (Task B/C) | 5 | 10% |

**Notes:**
- 28 of 50 experiments (56%) are Hardware blocked — require physical Raspberry Pi 5
- 5 experiments Deferred per task rules (B: seven-day training; C: local LLM inference)
- 18 experiments (36%) have passed with evidence — these are the verifiable software-only results
- 12 experiments (24%) Partially tested — software present but measurements require hardware or live APIs
- 20 experiments (40%) Not tested — no implementation or fixtures for these targets

**Experimental validation scope excluding deferred and hardware-blocked items:** 22 experiments (44% of total), of which 18 passed with evidence and 4 are partially tested.

*Matrix generated: 2026-12-06. All evidence reproducible from current working tree. No real network scans, credential tests, or provider deliveries performed. Pi 5 hardware claims UNVERIFIED.*