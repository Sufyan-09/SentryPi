# SentryPi: home network security monitoring appliance

SentryPi is a self-hosted appliance that watches a home network and tells you, in plain
English, when a device starts behaving badly. It lets *you* decide what to do about it.
It is designed to run on a Raspberry Pi 5, or any Debian machine, so that a non-specialist
can operate it safely. There are two ways to place it:

| Placement | How | Hears | Can block |
|---|---|---|---|
| **In the path** | A transparent bridge between two network ports | What crosses the bridge | Yes, after you confirm |
| **Passive** (`SENTRYPI_TOPOLOGY=passive`) | Listens on a mirror port or shared segment; needs only `CAP_NET_RAW` | What reaches that one interface | No. Your router does that |

Neither sees traffic that never reaches it, such as devices talking to each other through a
switch it is not mirroring. SentryPi warns when it seems to hear only part of the network.
IPv6 is counted, not analysed.

* **Nothing is blocked without your confirmation.** Remediation is two-phase
  (request → confirm). Every action is written to an append-only, hash-chained audit log,
  and executed actions can be rolled back.
* **Plain English by default.** *Home* (Layman) mode strips rule IDs, MITRE technique
  codes, CVEs and raw addresses from what you see. *Professional* mode shows full detail.
  The stripping happens in the API, not in CSS.
* **Local-first.** Detection, storage, the dashboard and alert translation run on the
  device. The only outbound requests are:
  * threat-feed downloads (Tor, FireHOL, Hagezi): daily when `SENTRYPI_FEEDS_AUTO_REFRESH`
    is on (the default in prod), or when a refresh is requested. Nothing is sent with them;
  * CVE lookups to NVD, made when a vulnerability scan runs. These carry only a product
    name and version, such as `lighttpd 1.4.59`;
  * notification pushes for high and critical alerts (off in dev). These carry a device
    name and a one-line summary, never a MAC address, IP address or rule ID (T-NT-02);
  * threat-intel reputation lookups (CrowdSec, AlienVault OTX, AbuseIPDB), only when you
    enable a provider and give it an API key. They carry only the public internet address
    named in an alert, never a LAN address, and are cached for a day and capped per day
    (`SENTRYPI_THREAT_INTEL_DAILY_LIMIT`, default 500);
  * other opt-in integrations.

  There is no telemetry.

> **Project status: development (`0.2.0`, not yet tagged).** It runs end-to-end in
> *mock* mode on any machine, and CI runs on Linux and Windows. **It has not been
> validated on a physical Raspberry Pi 5**: see
> [`docs/testing/HARDWARE_VALIDATION_PLAN.md`](docs/testing/HARDWARE_VALIDATION_PLAN.md).

## Who it is for

* **Households:** you want to know when a smart bulb starts uploading gigabytes at 3 am,
  without learning what a SIEM is.
* **Students and enthusiasts:** a small, fully tested SOC pipeline to study and extend:
  rules, anomaly detection, IDS ingestion, audit, and a hardware abstraction layer (HAL).

## Architecture in one picture

In-path placement is shown. Placed passively, SentryPi is attached to one interface and the
bridge manager, nftables and the privileged helper are not used at all.

```
            ┌─────────────────────── SentryPi (one Python process) ───────────────────────┐
 modem ─ eth0 ─┤ HAL (mock │ lab │ real)  →  capture/aggregation  →  rules engine (SR-01…32) ├─ br0 ─ router
            │      │                                    anomaly (Isolation Forest)          │
            │      ├─ discovery + fragile-device guard  Snort / Suricata / Zeek adapters    │
            │      └─ bridge manager + nftables ───┐    DNS-security / monitoring adapters  │
            │                                       ▼              │                       │
            │   remediation (request → confirm → audit → rollback) ◄── alert pipeline ──► │
            │   SQLite (WAL) · Flask REST API · SSE / Socket.IO · static dashboard         │
            └──────────────────────────────────────────────────────────────────────────────┘
```

The full description is in [`docs/architecture/ARCHITECTURE.md`](docs/architecture/ARCHITECTURE.md).

## Features and their status

Status legend:
* **Verified**: implemented and covered by automated tests, run in CI.
* **Partial**: implemented with a stated gap.
* **Library**: implemented and tested, but no runtime path uses it yet.
* **Hardware**: depends on Pi or Linux networking that CI cannot exercise.

| Feature | Status | Notes |
|---|---|---|
| Static detection rules SR-01…SR-32 (the report's 21 plus 11 of our own), with MITRE mapping | Verified | `services/rules`. All 8 built-in scenarios are checked against exact expected rule sets |
| Per-device anomaly detection (Isolation Forest) with contamination guard | Off by default | `services/anomaly`; `SENTRYPI_ANOMALY_DETECTION_ENABLED=true` switches it on. Tested with generated data, never on real traffic |
| Alert pipeline: deduplication, cooldowns, Layman/Pro filtering | Verified | `services/alerts`, `api/routes.py` |
| Alert lifecycle: acknowledge, resolve, dismiss, reopen, and time-limited mutes | Verified | Every change is recorded with who, when and an optional note. Muted alerts are still stored, arrive closed and send no notification |
| Network map: internet traffic by country (last 24 h) | Verified (simulated locations on the mock HAL) | Needs `GeoLite2-Country.mmdb` in `SENTRYPI_DATA_DIR` on a real install; without it traffic shows as "location unknown". Never looked up online |
| Consent to monitoring: asked before anything is captured or scanned, can be withdrawn, every answer kept | Verified | One answer for the appliance, in the wording of the report. A withdrawal lasts, also when the database could not store it. Earlier installations are asked again |
| Permission to scan: for each device, denied by default, with an end | Verified | Separate from the consent to monitoring. Ending it cancels a running scan |
| Authentication | Verified | One account; bcrypt; JWT sessions; idle timeout; TOTP; single-use recovery key; login rate limit; CSRF; forced first-login password change |
| Two-phase remediation with hash-chained audit log and rollback | Verified | `services/remediation`. The audit log is append-only by SQLite trigger |
| Device discovery, onboarding grace periods, owner verification, fragile-device guard | Verified | `services/discovery`. Fragile devices are never actively scanned. The owner can rename a device, label it and set or clear its fragile flag. Names and kinds come from DHCP, mDNS, SSDP and observed behaviour, read passively |
| Dashboard (static HTML/CSS/vanilla JS) with Home and Professional modes | Verified | A headless-Chrome test in CI covers login, the forced password change, live alerts, both modes and sign-out. The first-login flow was broken until 0.2.0 |
| Live events over SSE and Socket.IO | Verified | The opt-in SSE ticket flow was fixed in 0.2.0 |
| Snort IDS ingestion (JSON alert log) | Verified | Opt-in; Snort runs as its own service. 23 SentryPi signatures, each tested against the real Snort 3 binary in CI |
| SOC view: live alerts, timeline, filters, alert evidence, detection-rule catalogue with hit counts | Verified | Professional mode only ([doc](docs/architecture/SOC.md)). Every signature and behaviour rule carries a kind and MITRE techniques; offline MITRE ATT&CK library (Enterprise + ICS) with a coverage matrix |
| Suricata IDS: SentryPi's signature engine | Verified (real Suricata 7 and 8 in CI) | Opt-in (`SENTRYPI_SURICATA_ENABLED`); set up with `deploy/suricata/setup-suricata.sh` |
| Zeek: network activity and alert evidence | Verified (real Zeek in CI) | Opt-in (`SENTRYPI_ZEEK_ENABLED`); set up with `deploy/zeek/setup-zeek.sh` |
| DNS-security log ingestion (Pi-hole / AdGuard Home) | Partial | Opt-in; 62% coverage |
| Operational monitoring (Netdata / Uptime Kuma) | Partial | Opt-in; 33% coverage |
| Vulnerability scanning with CVE lookup (NVD) | Partial | Nightly at 02:00 (on in prod) and on demand (`POST /scan/run`); fragile, ignored and listen-only devices skipped. Scan history and a findings view are not built yet |
| Threat feeds (blocklists) with atomic swap; offline GeoIP | Verified | `services/feeds`. Refreshed daily in the background (on in prod) |
| Notifications (ntfy; WhatsApp optional) | Verified (mocked HTTP) | Off in dev; on by default in prod |
| Alert translation (templates; optional local Qwen2.5 via llama.cpp) | Verified (templates) | The llama path needs the `llm` extra and a model file |
| Health monitoring (thermal, disk, capture stall) | Verified (mock HAL) | |
| Transparent bridge + nftables, with a 90 s watchdog rollback | Hardware | Ruleset syntax is checked in CI (`nft -c`); lab tests use network namespaces |
| Threat-intel reputation (CrowdSec, OTX, AbuseIPDB) | Verified (stubbed providers) | Opt-in per provider. New alerts naming a public address are looked up in the background and marked when the address is known-bad. Not yet tried against the live provider APIs |
| Backup and restore (encrypted, verified, audited) | Verified (mock HAL) | System tab and `/api/v1/backups`; daily backup on in prod; restore needs the owner's password ([doc](docs/deployment/BACKUP_AND_RESTORE.md)) |
| Operator-approved Nmap scans (LAN-only) | Verified (mock HAL) | *Check open ports* in the device drawer: request, confirm, background scan, audit log. Fragile and undiscovered devices are refused |
| OTA update check and verification (GPG + SHA-256) | Library | Not invoked at runtime; releases are not signed yet |

## Supported platforms

| Platform | Status |
|---|---|
| Raspberry Pi 5, Raspberry Pi OS (Debian 13 "trixie", Python 3.13; Debian 12 "bookworm" Legacy, Python 3.11, also supported), `real` HAL | Target platform. **Not yet validated on hardware** |
| Debian/Ubuntu x86-64, Python 3.11–3.14 | CI-tested (mock HAL; Linux-specific tests unprivileged) |
| Windows, Python 3.14 | CI-tested for development (4 Linux-only tests skipped) |
| ARM64 (aarch64) dependency installability | Every locked dependency resolves for aarch64 by resolution; not run in CI |

## Quick start (mock appliance, any OS)

```bash
git clone https://github.com/Sufyan-09/SentryPi.git && cd SentryPi
python -m venv .venv && source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e ".[ml]"                                     # add ",dev" to run the tests
cp .env.example .env

sentrypi --scenario bulb_exfil --password 'Your-First-Password!' --port 5000
# equivalently: python -m sentrypi.app --scenario bulb_exfil ...
```

Open <http://127.0.0.1:5000/console> and sign in as `admin`. You will be made to change the seeded
password first (`T-AU-01`). The `bulb_exfil` scenario then starts producing alerts.
`sentrypi --help` lists all options. Other scenarios: `quiet_home`, `telnet_probe`,
`dns_tunnel`, `c2_beacon_fanout`, `new_device_3am`, `arp_conflict`, `fragile_medical`.

To run a scenario headlessly and print what it detected:

```bash
python -m sentrypi.sim.runner bulb_exfil
```

## Development

```bash
pip install -e ".[dev,ml]"
pytest                                   # ~610 tests, a few minutes
ruff check . && mypy src                 # both must be clean
bash scripts/run_all_scenarios.sh        # 8 scenarios vs. exact expected rules
```

See [`CONTRIBUTING.md`](CONTRIBUTING.md), [`docs/development/TESTING.md`](docs/development/TESTING.md),
and [`docs/development/CI_CD.md`](docs/development/CI_CD.md) for every CI gate and how to
run it locally.

## Configuring integrations

Everything is configured with `SENTRYPI_*` environment variables or a `.env` file. The
full, generated list is in [`docs/development/CONFIGURATION.md`](docs/development/CONFIGURATION.md).
All integrations are **off by default**:

| Integration | Enable with | Reads |
|---|---|---|
| Snort | `SENTRYPI_SNORT_ENABLED=1` | `SENTRYPI_SNORT_ALERT_LOG` (JSON) |
| Suricata | `SENTRYPI_SURICATA_ENABLED=1` | `SENTRYPI_SURICATA_EVE_LOG` (`eve.json`, `alert` records) |
| Zeek | `SENTRYPI_ZEEK_ENABLED=1` | `SENTRYPI_ZEEK_LOG_DIR` (JSON logs: notices become alerts; conn/dns/http/ssl become network events) |
| Pi-hole / AdGuard Home | `SENTRYPI_DNS_SECURITY_ENABLED=1` | Query log |
| Netdata / Uptime Kuma | `SENTRYPI_MONITORING_ENABLED=1` | Metrics endpoint |
| ntfy / WhatsApp | `SENTRYPI_NTFY_*`, `SENTRYPI_WHATSAPP_*` | Push only |
| GeoLite2 country database (network map) | Copy `GeoLite2-Country.mmdb` (free MaxMind account) into `SENTRYPI_DATA_DIR`; needs the `capture` extra (`maxminddb`) | Local file only |

SentryPi never launches, configures or controls these tools. It only reads their output.

## Deployment

On a Pi or Debian host: `sudo deploy/install.sh` installs into a virtualenv with the
`capture` extra and sets up the systemd units in `deploy/systemd/`. Then put a TLS reverse
proxy in front of it ([`docs/deployment/CADDY.md`](docs/deployment/CADDY.md)). Read
[`docs/deployment/`](docs/deployment/) and the
[hardware validation plan](docs/testing/HARDWARE_VALIDATION_PLAN.md) first: bridge mode can
take the home network offline if misconfigured, and that is why it has a watchdog rollback.

## Security and privacy

* Report vulnerabilities privately as described in [`SECURITY.md`](SECURITY.md).
* No telemetry. The network map resolves countries locally. The outbound requests are
  listed at the top of this file.
* Production mode (`SENTRYPI_ENV=prod`) refuses the development secret key; production
  serving requires secure cookies.
* Network-impacting actions (blocking, rollback) require explicit confirmation and are
  audited. Bridge activation is protected by a watchdog rather than a confirmation step
  (see the API reference).
* CI enforces pip-audit, Bandit, Gitleaks, zero lint and type findings, and a coverage
  floor.

## Known limitations

* No validation on physical Raspberry Pi hardware yet.
* OTA updates are a library with no runtime path yet.
* Releases are not signed. Do not point the OTA updater at them.
* Browser testing covers one smoke flow (`scripts/e2e_dashboard_smoke.py`), not the whole UI.

## Releases and versioning

Semantic Versioning, with the version in one place (`sentrypi.__version__`). Changes are
listed in [`CHANGELOG.md`](CHANGELOG.md). Tagging `vX.Y.Z` builds a **draft** GitHub Release
with an sdist, a wheel, an appliance archive, a CycloneDX SBOM and `SHA256SUMS`; a
maintainer reviews and publishes it. See [`docs/releases/RELEASING.md`](docs/releases/RELEASING.md).

## Documentation

Start at [`docs/README.md`](docs/README.md). The current project status, open decisions and
plan are in [`docs/STATUS.md`](docs/STATUS.md).

## License

MIT. See [`LICENSE`](LICENSE).
