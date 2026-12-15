# SentryPi — Open-Source Tool Assessment

**Date:** 2026-12-04  
**Scope:** Network intrusion detection, discovery, threat intelligence, DNS security, vulnerability visibility, advanced integrations.  
**Constraint:** Do not add tools merely because they appear in a report. Each must solve a genuine gap, run on Raspberry Pi 5 (or be a justifiable x86 sidecar), support ARM64/Debian, integrate through existing SentryPi services, and pass licensing review against the MIT project.

## Mandatory objective: Snort 3

Snort is a required investigation and integration objective per the master execution prompt. The evaluation below is the design basis.

### Snort 3 — investigation findings

| Question | Answer |
|---|---|
| Appropriate version | Snort 3 (current stable 3.x series). Snort 2.9 is legacy; Snort 3 is the actively maintained branch with better multi-threading and Lua/JIT detection. |
| Pi 5 / Debian compatibility | Snort 3 builds on Debian/ARM64. Raspberry Pi 5 is ARM64 (aarch64) running Raspberry Pi OS (Debian 13 "trixie"; Debian 12 "bookworm" as Legacy). No fundamental blocker, but Snort 3 is not packaged by Debian (its `snort` is 2.9); it is built from source with `deploy/snort/build-snort3.sh`. |
| ARM64 availability | Source builds on aarch64. Official binary packages focus on x86_64; ARM64 requires source build or third-party packaging. Build time on Pi 5 is non-trivial (30–90 min depending on cooling). |
| Dependencies | libpcap, libdnet, libnghttp2, libflatbuffers, OpenSSL, zlib, liblzma, libarchive, PCRE2, hyperscan (optional but recommended), DAQ (Data Acquisition library), CMake, Flex/Bison. Heavy build dependency set. |
| Rule management | Snort rules (.rules text files). Community rules free; registered/subscriber rules require oinkcode. Rule updates via `snort -T` validation or PulledPork / snort-update tooling. No built-in auto-update daemon. |
| Alert output formats | Unified2 (binary, legacy), JSON (Snort 3 supports JSON alert output via `output alert_json`), syslog, console. JSON output is the natural fit for SentryPi ingestion. |
| Packet capture requirements | libpcap / DAQ. Reads from interface or pcap file. On Pi 5, AF_PACKET via libpcap needs `CAP_NET_RAW` or root — conflicts with SentryPi's privilege model (app runs as unprivileged `sentrypi`; only helper is root). Snort would need its own capability or a capture-sidecar. |
| Resource consumption on Pi 5 | Moderate to high. Snort 3 is multi-threaded but still CPU-intensive at line rate. Memory scales with rule count. On a Pi 5 (16 GB config in `config/hardware.pi5.yaml`) it is feasible with a constrained ruleset; on 4/8 GB it is tighter. Packet capture overhead is real. |
| Integration with capture pipeline | SentryPi already captures frames via `ScapyPacketSource` (AF_PACKET) on `br0` (`hal/real/drivers.py:209-244`) and routes them through the aggregator (`context.py:314-330`). Snort would be a **parallel consumer** of the same interface or a separate pcap tap — it cannot simply reuse SentryPi's in-process Scapy frames without a bridge. |
| Alert normalization | Snort JSON alerts → `services/capture/aggregator.py`-style ingestion adapter → `Observation`/`Detection` objects → `AlertPipeline` (`services/alerts/pipeline.py`) → dedup/cooldown → SQLite → dashboard/notifications. |
| Dedup / severity / cooldown | Snort has its own throttling (`threshold.conf`). SentryPi should treat Snort alerts as external detections: normalize `sid`/`gid`/`msg`/`priority`/`classification`, map to existing `Severity`, apply SentryPi cooldown via `AlertPipeline`, dedup on `sid|src|dst`. |
| Config / service management | `snort.conf` + per-rule files. Runs as daemon via systemd or supervised process. Needs a rules directory, a white/black list directory, and a log directory. |
| Licensing | Snort is GPL-2.0 (with a special exception for linking). Snort 3 source is GPL-2.0. As a **separate process/sidecar**, GPL distribution obligations are limited, but bundling Snort binaries in a shipped MIT-licensed appliance image requires legal review. Preferred: document Snort as an optional operator-installed component, not a pip dependency. |
| Verdict | **REQUIRED (investigation)**. Feasible on Pi 5 but heavy. Recommended as an optional, configurable sidecar — not enabled by default — with JSON alert output piped to a SentryPi ingestion adapter. |

### Snort integration design (target architecture)

```
br0 (AF_PACKET, libpcap/DAQ)
    ↓
Snort 3 (daemon, CAP_NET_RAW, JSON alert output to stdout/socket/file)
    ↓
sentrypi-snort-adapter (new service, unprivileged, reads Snort JSON)
    ↓
normalize (sid/gid/msg/priority/classification → Severity + Observation)
    ↓
AlertPipeline (dedup, cooldown, MITRE mapping, plain-English translation)
    ↓
SQLite + dashboard + notifications
```

**New files expected:**
- `src/sentrypi/services/snort/adapter.py` — Snort JSON ingestion + normalization
- `src/sentrypi/services/snort/__init__.py`
- `config/snort/` — `sentrypi.lua` (Snort 3 Lua tweak) and `rules/sentrypi.rules`; setup in `deploy/snort/README.md` (the original plan said `snort.conf`, which is Snort 2 syntax)
- `tests/unit/test_snort_adapter.py` — normalization, dedup, malformed JSON handling
- `tests/integration/test_snort_ingest.py` — adapter → pipeline → storage

**Affected existing files:**
- `context.py` — wire `SnortService` (or adapter) into `Application`
- `api/routes.py` — optional Snort status endpoint (read-only)

**Why Suricata is NOT also being added:** The master prompt explicitly says "Do not integrate both engines merely to increase the number of tools." Snort is the mandated objective. Suricata is already referenced in `EveTailer` (`aggregator.py:236`) as a planned ingestion path but is not implemented as a running service. Adding Suricata alongside Snort would duplicate the IDS pipeline and double resource consumption on the Pi. Recommendation: evaluate Suricata only if Snort proves infeasible on Pi 5, as a documented alternative — not concurrently.

---

## Tool-by-tool evaluation

### Network intrusion detection

| Tool | License | Purpose | Existing in SentryPi? | Pi 5 / ARM64 / Debian? | Resources | Adds services? | Integrates? | Risks | Verdict |
|---|---|---|---|---|---|---|---|---|---|
| **Snort 3** | GPL-2.0 | Signature IDS, packet inspection | No (planned via EveTailer only) | Buildable on ARM64/Debian; not in Debian 12 default repo | Moderate-high CPU/RAM | Yes (daemon) | Via JSON → adapter → pipeline | GPL; build burden; capture privilege | **REQUIRED** |
| Suricata | GPL-2.0 | Signature IDS + NSM (EVE JSON) | No running service; `EveTailer` stub exists | ARM64 packages available | Moderate-high | Yes | Via EVE JSON → `EveTailer` | Duplicates Snort; heavy | **FUTURE** (alternative only) |
| Zeek | BSD-3-Clause | Protocol-level network logs (conn, DNS, HTTP, TLS) | No | ARM64 packages available | Moderate | Yes | Via log tailing → aggregator | Lightweight enough for Pi | **OPTIONAL** |

### Network discovery

| Tool | License | Purpose | Existing? | Pi 5 suitability | ARM64/Debian? | Resources | Adds services? | Integrates? | Risks | Verdict |
|---|---|---|---|---|---|---|---|---|---|---|
| **Nmap** | NPSL | Active port/OS scanning | No (stub via EveTailer) | Yes | ARM64 packages available | Moderate (scan-time only) | No | Via `DiscoveryService` fragile guard | NPSL not OSI-approved; active scanning risk | **HIGH PRIORITY** (guard already present; enable with consent) |
| **arp-scan** | GPL-3.0 | Layer-2 host discovery | No | Yes | ARM64 packages available | Very low | No | Via discovery registry | Requires raw sockets / capability | **EVALUATED DECLINED** — no meaningful benefit beyond Scapy discovery; privilege conflict (Flask app runs as unprivileged sentrypi; arp-scan requires CAP_NET_RAW); duplicate data from existing AF_PACKET capture; security risk from privilege elevation |

### Threat intelligence / reputation

| Tool | License | Purpose | Existing? | Pi 5 suitability | ARM64/Debian? | Resources | Adds services? | Integrates? | Risks | Verdict |
|---|---|---|---|---|---|---|---|---|---|---|
| **CrowdSec** | MIT | IP reputation + local scenarios | No | Yes (ARM64 packages) | Debian packages | Low-moderate | Yes (local API) | Via feeds/remediation enrichment | Egress to CrowdSec API; consent needed | **OPTIONAL** |
| **AlienVault OTX** | Apache-2.0 (SDK) | Threat-indicator enrichment | No | Yes (Python SDK) | PyPI | Low | No | Via feeds manager | API quota; external queries | **OPTIONAL** |
| **AbuseIPDB** | Commercial API | IP reputation lookup | No | Yes (HTTP API) | N/A | Low | No | Via feeds manager | API key; external queries; consent | **OPTIONAL** |

### DNS security

| Tool | License | Purpose | Existing? | Pi 5 suitability | ARM64/Debian? | Resources | Adds services? | Integrates? | Risks | Verdict |
|---|---|---|---|---|---|---|---|---|---|---|
| **Pi-hole** | EUPL-1.2 (core) / FTL separate | DNS sinkholing + visibility | No | Yes | ARM64 packages | Low-moderate | Yes (DNS server) | Via DNS logs / blocklist import | License mixing (EUPL + GPL FTL); double DNS | **OPTIONAL** |
| **AdGuard Home** | GPL-3.0 | DNS filtering + blocking | No | Yes | ARM64 binary | Low-moderate | Yes (DNS server) | Via DNS logs | GPL-3.0; double DNS | **OPTIONAL** |

### Vulnerability visibility

| Tool | License | Purpose | Existing? | Pi 5 suitability | ARM64/Debian? | Resources | Adds services? | Integrates? | Risks | Verdict |
|---|---|---|---|---|---|---|---|---|---|---|
| **Existing scanner** | — | NVD CVE lookup by IP; Shodan opt-in | `services/vulnscan/scanner.py` | Yes | Native | Low | No | Native | NVD rate limits; Shadan off by default | **PARTIAL** |
| **Trivy** | Apache-2.0 | Container / filesystem vuln scanning | No | ARM64 binary | Yes | Moderate | No | Via vulnscan service | Only relevant if containerized | **NOT RECOMMENDED** (no container footprint) |

### Advanced integrations

| Tool | License | Purpose | Pi 5 suitability | ARM64/Debian? | Resources | Adds services? | Integrates? | Risks | Verdict |
|---|---|---|---|---|---|---|---|---|---|
| **Wazuh** | GPL-2.0 | HIDS / FIM / log analysis | Manager too heavy; agent possible | Packages available | Moderate-high | Yes | Via alerts pipeline | AGPL-adjacent complexity | **FUTURE** |
| **MISP** | AGPL-3.0 | CTI sharing / IOC import | Server-side only | Yes | Heavy | Yes | Via feeds | AGPL; operational overhead | **FUTURE** |
| **OpenCTI** | Apache-2.0 (Community) | CTI knowledge graph | Too heavy for Pi | Yes | Heavy | Yes | Via feeds | Enterprise split | **FUTURE** |
| **Malcolm** | Apache-2.0 | Full NSM stack | x86-designed; too heavy | Docker-focused | Very heavy | Yes | Replaces capture | Not Pi-suitable | **NOT RECOMMENDED** |
| **Arkime** | Apache-2.0 | PCAP indexing / forensics | Too heavy for Pi | Yes | Very heavy | Yes | Via capture | Storage/CPU | **NOT RECOMMENDED** |
| **RITA** | GPL-3.0 | Beacon analysis | x86-first; heavy | Yes | Heavy | Yes | Via capture | Not Pi-default | **FUTURE** |
| **Greenbone / OpenVAS** | GPL-2.0 | Full vuln management | Too heavy for Pi | Yes | Very heavy | Yes | Via vulnscan | Not Pi-default | **NOT RECOMMENDED** |
| **ntopng** | GPL-3.0 | Traffic telemetry | Overlaps capture | Yes | Moderate-heavy | Yes | Via capture | Duplicates aggregator | **OPTIONAL** |
| **Netdata** | GPL-3.0 | Host telemetry | Possible | Yes | Low-moderate | Yes | Via health | Another agent | **OPTIONAL** |
| **Uptime Kuma** | MIT | Availability monitoring | External monitor | N/A | Low | Yes | Via notify | Not core detection | **P3** |
| **fail2ban** | GPL-2.0 | Host brute-force protection | Only if SSH exposed | Yes | Low | Yes | Via remediation | Narrow scope | **P3** |

---

## Licensing position

SentryPi is MIT (`README.md:118-120`). Directly incorporating GPL/AGPL source into `src/sentrypi` would change distribution obligations. All GPL/GPL-like tools above (Snort, Suricata, Wazuh, Pi-hole core, AdGuard, fail2ban, etc.) are recommended **only as separate processes/sidecars**, with clear operator installation and explicit license notices in documentation. No GPL code is copied into the Python package.

---

## Resource policy for Raspberry Pi 5

- No IDS/NSM service enabled by default on Pi 5.
- Snort (if adopted) runs with a constrained ruleset and CPU/memory caps via systemd `CPUQuota`/`MemoryMax`.
- PCAP retention bounded by `storage/retention.py`; log rotation configured.
- All integrations independently enable/disable via `settings.py` flags (`SENTRYPI_*` env).

---

## Next step

Complete the reference-report comparison table (blocked on missing report), then create `docs/planning/IMPLEMENTATION_ROADMAP.md` (since done; now in `docs/history/planning/`) with Snort as a defined phase.
