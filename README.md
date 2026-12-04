# SentryPi — Home Network Security Operations Center

A self-hosted appliance that watches your home network, tells you (in plain English)
when something on it starts behaving badly, and lets *you* decide what to do about it.
It runs on a Raspberry Pi 5 (or any Debian box) sitting between your modem and your
router, and it is designed so that a non-specialist can operate it safely:

* **Nothing is blocked without your confirmation.** Remediation is two-phase:
  request → confirm → audit → rollback, and every action is written to an
  append-only audit log.
* **The default view is plain English.** A "Home" mode strips rule IDs, MITRE
  technique codes, CVEs and raw addresses from what you see; a "Professional"
  mode shows the same data with full technical detail. The stripping happens in
  the API, not in CSS (`T-UI-02`).
* **Your addresses never leave the network.** GeoIP-style mapping on the
  dashboard is illustrative; the appliance does not send device data anywhere.

## Quick start (mock appliance on any machine)

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt            # + pip install -e ".[ml]" for anomaly detection
cp .env.example .env

PYTHONPATH=src python -m sentrypi.app \
    --scenario bulb_exfil --password 'Your-First-Password!' --port 5000
```

Open <http://127.0.0.1:5000>, sign in as `admin`, and rotate the seeded password
(the appliance forces this at first login, `T-AU-01`). The `bulb_exfil` scenario
replays a compromised smart-bulb exfiltrating data, so the dashboard fills with
live, translated alerts.

Built-in scenarios (each is a small assertion about what *should* be detected):

| scenario | expected |
|---|---|
| `quiet_home` | zero alerts — false-positive guard |
| `bulb_exfil` | SR-01/SR-17 data-exfiltration alerts |
| `telnet_probe` | SR-04/SR-13/SR-14 reconnaissance |
| `dns_tunnel` | SR-10/SR-11 covert channels |
| `c2_beacon_fanout` | SR-09/SR-12 command-and-control |
| `new_device_3am` | SR-05/SR-08 unknown device at an odd hour |
| `arp_conflict` | SR-20/SR-21 address hijacking |
| `fragile_medical` | nothing — fragile devices are never scanned |

`bash scripts/run_all_scenarios.sh` replays all eight headlessly and fails if any
behaves differently.

## Architecture

```
capture (scapy/mDNS/nmap or mock)
    → discovery registry (vendors, trust, grace windows, fragile classes)
    → rules engine (SR-01…SR-21, config/static_rules.yaml)
    → anomaly service (Isolation-First baseline per device, contamination-guarded)
    → alert pipeline (cooldown → MITRE mapping → plain-English translation)
    → SQLite (+WAL, append-only audit) · ntfy/WhatsApp notify · WebSocket stream
remediation service (request → confirm → nftables via privileged helper → audit)
```

* `src/sentrypi/hal/` — hardware abstraction: `mock` (simulation), `lab`
  (Linux netns), `real` (Pi 5). The app itself never calls `ip`/`nft`.
* `src/sentrypi/services/` — discovery, rules, anomaly, vulnscan, feeds, LLM
  translation (template or llama-cpp), notify, remediation, OTA, health,
  onboarding, capture, bridge.
* `src/sentrypi/api/` — Flask app, JWT + TOTP auth, idle-timeout middleware,
  same-origin enforcement on mutations.
* `src/sentrypi/web/static/` — dependency-free dashboard (vanilla JS, no build
  step, works offline on the LAN).

The REST surface is `/api/v1/…`: health, auth (login/session/logout/
change-password/TOTP/recovery), status, rules, MITRE coverage, devices (+queue,
verify, detail), alerts (+acknowledge, summary), remediation
(request/confirm/rollback/history/audit-verify), onboarding, bridge, feeds,
scan, geoip, OTA history, settings, diagnostics.

## Configuration

Everything is validated at startup (`T-CF-01` — the app refuses to boot on bad
config rather than failing later in a thread). Copy `.env.example` to `.env`;
every key is `SENTRYPI_<NAME>` and documented inline. Hardware expectations
(interface names, bridge, capture BPF) live in
`config/hardware.{dev,pi5}.yaml`.

## Deploying on the appliance

See [deploy/README.md](deploy/README.md). One command:

```bash
sudo bash deploy/install.sh
```

creates the unprivileged `sentrypi` user, installs to `/opt/sentrypi`, generates
a real secret, and enables two systemd units: the app (unprivileged) and
`sentrypi-helper` (root, sandboxed, allow-listed verbs over a Unix socket — the
only process allowed to touch `ip`/`nft`; D-04). The nftables ruleset
(`deploy/nftables/sentrypi.nft`) is reviewable as a unit and is only ever loaded
through the helper.

## Tests

```bash
PYTHONPATH=src pytest            # 426 passed, 5 skipped (Windows, all deps installed)
```

* `tests/unit/` — one module per service (rules, anomaly, discovery, vulnscan,
  remediation, LLM translation, notify/feeds, bridge, HAL boundaries, helper
  protocol, storage/WAL, health).
* `tests/integration/` — the HTTP contract the dashboard actually talks to
  (`T-AU-01/04`, `OQ-05` idle timeout, `FR-19` rate limit, `T-UI-02`
  Layman stripping, `T-OB-01` consent gate, `T-RM-*` two-phase remediation,
  cross-origin refusal) and the end-to-end capture→alert pipeline.

The four skips are Windows skips: the netns lab and `AF_UNIX`/`SO_PEERCRED`
helper-socket tests only run on Linux.

## License

MIT — see [LICENSE](LICENSE).
