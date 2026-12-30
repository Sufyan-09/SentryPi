# SentryPi architecture

This document describes the system as implemented at `0.2.0`. Where something is planned
or only partly wired, it says so.

## Deployment shape

There are two. **In the path** (`SENTRYPI_TOPOLOGY=behind_router` or `downstream_of_router`):

```
 modem ── eth0 ─┐                                   ┌─ USB GbE ── home router / switch
                │   br0 (transparent bridge)        │
                └──────────────┬────────────────────┘
                               │ packets (read-only capture)
              ┌────────────────┴─────────────────────────────────────────────┐
              │ sentrypi.service  (unprivileged user `sentrypi`)              │
              │   Flask API + dashboard · detection pipeline · SQLite (WAL)   │
              └────────────────┬─────────────────────────────────────────────┘
                               │ AF_UNIX socket, SO_PEERCRED-checked
              ┌────────────────┴─────────────────────────────────────────────┐
              │ sentrypi-helper.service (root, systemd-sandboxed)             │
              │   the ONLY process allowed to run `ip` / `nft`                │
              └──────────────────────────────────────────────────────────────┘
```

**Passive** (`SENTRYPI_TOPOLOGY=passive`): one interface, no helper, no bridge.

```
 router ── switch or virtual network ── devices
                     │ mirror port, or a shared segment
                     │ enpXsY  (SENTRYPI_CAPTURE_INTERFACE, promiscuous, never sent to)
        ┌────────────┴───────────────────────────────────────────┐
        │ sentrypi-passive.service (user `sentrypi`, CAP_NET_RAW) │
        └────────────┬───────────────────────────────────────────┘
                     │ management interface: the dashboard
```

The bridge driver is replaced by one that refuses everything (`hal/passive.py`), so no
request can reach the kernel's firewall or the helper, whatever the API is asked.

In the path:

* The application never runs as root. Every privileged operation (bridge creation,
  nftables changes) is a narrow, validated request to `deploy/sentrypi_helper.py`. The
  helper checks the peer's UID with `SO_PEERCRED`.
* Management traffic reaches the dashboard through a `mgmt0` macvlan and a TLS reverse
  proxy (Caddy or nginx; see `docs/deployment/CADDY.md`).
* Hardware profiles live in `config/hardware.<profile>.yaml`.

## Process model

One Python process, multi-threaded:

| Thread | Role |
|---|---|
| Flask / Werkzeug or a production WSGI server | REST API, static dashboard, SSE stream, Socket.IO |
| Tick loop (`app._start_live_loop`) or `ScenarioRunner` | Drives `Application.tick()` once a second in lab/real mode, or simulated time in mock mode |
| LLM worker | Translates alerts off the request path, with a template fallback |
| Notifier queue | Sends pushes without blocking the pipeline |

`sentrypi.context.Application` is the composition root. It constructs every repository
and service from `Settings`, so a test can build an isolated appliance in one call.

## Source layout (`src/sentrypi/`)

| Package | Responsibility |
|---|---|
| `app.py` | Flask application factory, security headers, rate limiter, CLI entry point (`sentrypi`) |
| `context.py` | `Application`: wiring, `start()`/`stop()`, `tick()` and `status()` |
| `settings.py` | `Settings` (pydantic-settings, `SENTRYPI_*`) with validation and production guards |
| `clock.py` | Injectable clock: frozen for tests and replay, scalable for demos, timezone-aware for time-of-day rules |
| `api/` | `auth.py` (accounts, sessions, TOTP, recovery, SSE tickets), `routes.py` (REST, CSRF, Layman filtering), `events.py` (SSE and Socket.IO) |
| `core/` | Data models (`Alert`, `Detection`, `Device`, …), the event bus, ID helpers |
| `hal/` | Hardware abstraction: `interfaces.py` (protocols), `mock/` (simulator), `lab/` (Linux network namespaces), `real/` (Pi drivers via the helper) |
| `services/alerts` | `AlertPipeline`: contamination guard → MITRE → mutes → dedup and store → publish → translate → notify. A rule's own `cooldown_s` decides when its alert may repeat, from exactly that many seconds on; storage never waits longer, and the engine looks its last alert up after a restart. Other sources have 900 s |
| `services/rules` | Static rules engine (`config/static_rules.yaml`, SR-01…SR-32): metric, event, blocklist and time-box rules |
| `services/anomaly` | Per-device Isolation Forest with a clean-data training window |
| `services/discovery` | Passive-first discovery, OUI lookup, fragile classification, grace policy |
| `services/capture` | Metric aggregation from packet metadata; `EveTailer` for Suricata |
| `services/snort`, `suricata`, `zeek` | Read-only ingestion of external IDS output (opt-in) |
| `services/dns_security`, `monitoring` | Read-only ingestion of Pi-hole/AdGuard logs and of Netdata/Uptime Kuma metrics (opt-in) |
| `services/vulnscan` | HAL-driven service scan, NVD CVE lookup, 02:00 scheduler, fragile guard |
| `services/remediation` | Two-phase actions: request → confirm → execute → audit → rollback |
| `services/bridge` | Bridge state machine with a 90 s watchdog rollback |
| `services/feeds` | Blocklists (atomic swap) and offline GeoIP |
| `services/health` | Thermal, disk and capture-stall checks |
| `services/notify` | ntfy and WhatsApp |
| `services/llm` | Template or llama.cpp translation, with output validation |
| `services/onboarding` | Consent to monitoring with its history (`consent.py`), and the setup wizard state |
| `services/backup` | **Library:** consistent, verified, optionally encrypted backups and restore |
| `services/ota` | **Library:** release check and GPG + SHA-256 verification |
| `services/nmap` | **Library:** operator-approved, LAN-only scans |
| `services/threatintel` | **Instantiated but unused:** reputation connectors (CrowdSec, OTX, AbuseIPDB) |
| `storage/` | `Database` (one connection, RLock, WAL, migrations, online backup), repositories, cache, retention |
| `sim/` | Built-in scenarios and the scenario runner |
| `web/static/` | Build-free front end: the landing page (`landing.html`), the console (`index.html`, `app.js`, `soc.js`, `dial.js`), design tokens, vendored fonts and libraries |

## One tick (`Application.tick`)

1. **Capture.** Drain packet metadata from the HAL, update discovery, and aggregate
   per-device metrics.
2. **Policy.** The 24/48/72 h grace state machine emits device events as observations.
3. **Rules.** Observations feed the rules engine. Time-box rules use
   `Settings.timezone`. Detections go to the `AlertPipeline`.
4. **Optional adapters.** Poll Snort, Suricata, Zeek, DNS security and monitoring; their
   detections go through the same pipeline.
5. **Anomaly.** Train or score the per-device models, only with `SENTRYPI_ANOMALY_DETECTION_ENABLED=true`.
6. **Housekeeping.** Run health checks (their detections go through the pipeline) and
   retention.

The daily feed refresh, the 02:00 vulnerability scan and the daily backup are started from the
tick on background threads. Each has a setting and is on by default only when `env=prod`.

What the packet counters, the visibility verdict and device times mean is in
[`CAPTURE_AND_TIME.md`](CAPTURE_AND_TIME.md).

Every alert source, from rules and anomalies to IDS adapters and scans, produces the same
`Detection(Alert, dedup_key)`. Every one passes through the same pipeline, so
deduplication, Layman filtering, notification policy and audit treatment are uniform.

## Security boundaries

| Boundary | Control |
|---|---|
| Browser → API | Session cookie (HttpOnly, SameSite) or bearer JWT; idle timeout; CSRF for cookie mutations; same-origin check; rate limits; CSP, `frame-ancestors 'none'`, `nosniff`, `no-store` |
| API → privileged operations | Only through the helper socket (peer-UID check). The app never imports `subprocess` outside `hal/` (enforced by `tests/unit/test_hal_and_boundary.py`) |
| Destructive actions | Two-phase confirmation; append-only audit table (SQLite triggers) plus a SHA-256 hash chain that detects direct file edits |
| Network changes | The bridge watchdog rolls back unless verified within 90 s. nftables rules are validated (`nft -c`) |
| Active scanning | Fragile devices never scanned (vulnscan and nmap). Nmap restricted to LAN targets with operator consent |
| Data at rest | Password hashes (bcrypt), optional Fernet encryption of TOTP secrets, optional AES-256-GCM backups |
| Outbound | No telemetry. The outbound requests are listed in the README |

## Storage

SQLite in WAL mode (`synchronous=NORMAL`, `busy_timeout=5000`) through one connection
guarded by an RLock. Migrations are numbered SQL files recorded in `schema_version`.
Retention prunes old metrics and events (default 30 days). `Database.backup_to()` and
`restore_from()` use the online backup API.

## Hardware abstraction (HAL)

| Mode | Use | Where it runs |
|---|---|---|
| `mock` | Development, demos, CI: a simulated network driven by scenarios | Anywhere |
| `lab` | Integration on Linux: real bridges and nftables inside network namespaces | Linux, as root (`scripts/lab/`) |
| `real` | The appliance | Raspberry Pi 5 / Debian; **not yet hardware-validated** |

All three bundles satisfy the protocols in `hal/interfaces.py` (checked by tests).

## Known architectural gaps

* OTA, backup, Nmap and threat-intel are not connected to any runtime path (API, scheduler
  or CLI).
* Bridge activation through the API is a single authenticated request protected by the
  watchdog. It does not go through the two-phase confirmation that remediation uses.
* The default branch (`development`) and the release line (`main`) need an owner decision
  (`docs/development/CI_CD.md`).
