# Changelog

All notable changes to SentryPi are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). While the major version is
`0`, minor versions may contain breaking changes (see `docs/releases/RELEASING.md`).

Every entry can be traced to a commit or pull request in this repository. No release has
been tagged yet: `0.1.0` was the version string in the metadata of untagged builds from
`main`, and `0.2.0` is the first version intended to be tagged.

## [Unreleased]

### Added
- **A permission for each device that may be scanned**, apart from the consent to monitoring: denied by default, for 1 to 90 days,
  with or without the nightly scan, withdrawn in the device's drawer. `GET /api/v1/scan/permissions`,
  `POST /api/v1/devices/<id>/scan-permission` and `.../withdraw`. **After an update no device is scanned until somebody permits it.**
- A running scan is cancelled when its permission or the consent ends (status `cancelled`).
- The units for Suricata, Snort and Zeek run their engine only with consent. Run the setup scripts again to get them.
- Suricata 8 is tested in CI next to 7.
- **Releases side by side.** `deploy/release.py` builds a version in a folder of its own, switches to it after
  trying the migration on a copy, and goes back by itself or with `recover`. It works for any folder and service
  name. `deploy/install.sh` uses it. See `docs/deployment/RELEASES.md`.
- The console (Professional mode), `GET /api/v1/status` and `runtime.json` in the data folder say which release
  runs.
- A database backup before an upgrade migrates it.
- Engine states from observations (Professional: System, `GET /api/v1/services`): not installed, failed with its exit
  status, log inaccessible, stalled, unsupported version and others. `SENTRYPI_SURICATA_SERVICE`,
  `SENTRYPI_SNORT_SERVICE` and `SENTRYPI_ZEEK_SERVICE` name the units.
- `consent.json`, and `deploy/engines/consent_guard.py`, which lets an engine run only with consent. See `docs/architecture/IDS_LIFECYCLE.md`.
- `SENTRYPI_ANOMALY_DETECTION_ENABLED`, off by default: without it the Isolation Forest neither trains, loads
  nor scores a model. Rules, engines and recorded metrics do not depend on it.
- `GET /api/v1/status` says under `bridge.enforcement` whether a block would do anything here. Where it
  would not, the console shows the reason instead of the buttons, and the API refuses the block.
- **What is working.** The System page and `GET /api/v1/services` say for each part of SentryPi
  whether it works, is limited, cannot be confirmed, or is off. Professional mode shows the counters
  of refused and unreadable records.
- An action in the activity log can be undone there.
- The event stream says when the display mode has changed or the session has ended.
- **Capture visibility.** SentryPi tells a healthy capture socket apart from actually hearing the
  network. `GET /api/v1/capture` counts broadcast, multicast, its own and other devices' unicast
  frames, and the console warns when it seems to hear only part of the network. Judged from what
  arrives; nothing is sent. See `docs/architecture/CAPTURE_AND_TIME.md`.
- **IPv6 and other unread traffic is counted** (`unsupported_ipv6`, `unsupported_other`) and shown
  as not analysed. The capture counters now add up, and their meaning is documented.
- `deploy/install.sh --passive <interface>`, `deploy/systemd/sentrypi-passive.service` and
  `deploy/passive.env.example`: a passive installation without the helper, `CAP_NET_ADMIN`, a
  bridge or firewall rules.
- `SENTRYPI_NOTIFY_ENABLED` turns phone alerts off (or on in dev). Unset, they stay on when
  `SENTRYPI_ENV=prod`, as before.
- The event stream sends `alert.summary`, the severity counts, when they change and once a minute.
- **Passive placement.** `SENTRYPI_TOPOLOGY=passive` with `SENTRYPI_CAPTURE_INTERFACE` listens on
  a mirror port or shared segment without a bridge. Blocking is refused there, with the reason,
  instead of reporting success for a rule no traffic passes.
- **Packet capture is visible.** `GET /api/v1/capture` and the System tab show packets received,
  analysed and lost (by the kernel and by SentryPi), the interface's state and its last error.
  Each device has live counters, protocols and services. The Overview says "Not listening"
  instead of "All quiet" while no packets arrive.
- **Devices are identified passively** from DHCP, mDNS and SSDP and from what they do (gateway,
  video, printing, MQTT). The drawer gives the reason for each kind.
- SR-08 alerts list the addresses contacted. Alerts about SentryPi's own traffic say so; they are
  still raised.
- **Landing page.** `/` introduces SentryPi with a scroll-driven scene and leads to the console,
  which moved to `/console`. A browser with a session cookie goes from `/` straight to
  `/console`; `/welcome` always shows the landing page. Everything is served by the appliance.
- **New console design (Graphite and Brass).** The Overview opens with a 24-hour dial and one
  alert in full; the SOC tab is split into five views; devices show a traffic trace. Replaces
  the Neural Midnight theme. See `docs/ui/DESIGN_SYSTEM.md`.
- `scripts/contrast_report.py` measures the palette's contrast from the tokens.
- `GET /api/v1/devices` includes each device's hourly traffic (`traffic`).
- **All 21 rules from the FYP report.** Eleven were missing: bulb or sensor contacting many
  addresses, file sharing between home devices, ping flood, direct email, repeated contact
  with one address, SSH from smart-home devices, large UDP packets to many targets, many
  open connections, UPnP to the internet, silence followed by a burst, and many different
  DNS names (SR-22 to SR-32). SentryPi's own rules stay. `report_rule` in
  `config/static_rules.yaml` and the rules API links each to the report.
- **SOC view.** A SOC tab in Professional mode: live alert table with search, filters and
  pause; alerts over time; sensor state; alert detail with evidence, MITRE technique and
  history; most frequent rules and devices; and the full detection-rule catalogue with hit
  counts. New `GET /api/v1/soc/overview`, `/soc/alerts`, `/soc/rules` (Professional mode
  only). See `docs/architecture/SOC.md`.
- **SOC end to end.** Response actions in the SOC alert detail (*Isolate device*, *Block
  address*) through the confirm-and-audit flow, linked to the alert. Snort sensor health:
  whether a Snort process is running (new `SystemHealth.process_running` in the HAL),
  whether Snort's installed `sentrypi.rules` matches SentryPi's, and the community ruleset
  size. Community Snort rules, Suricata and Zeek alerts get a kind (and a default MITRE
  technique where one is clear) from their own classification. `deploy/snort/setup-snort.sh`
  sets up an installed Snort in one step and validates before changing anything.
- **Simulated Snort feed on mock hardware.** The command line replays alerts recorded from
  the real Snort 3 binary (`config/snort/sim/recorded_alerts.jsonl`, produced by
  `scripts/record_snort_alerts.py`) through the normal Snort adapter, so the SOC view has
  live data without a Pi. Off with `--no-sim-ids` / `SENTRYPI_SIM_IDS=0`; never with lab
  or real hardware.
- **Detection rule set.** SentryPi's Snort 3 signatures grow from 3 to 23 (scans, brute
  force, default logins, exploit attempts, IoT malware, botnet and Tor traffic, ICMP
  tunnels, crypto mining, SMB and UPnP exposure). Every Snort and behaviour rule now has a
  kind and MITRE techniques, and Snort alerts carry them. Each signature is tested against
  the real Snort 3 binary: it fires on its attack, and ordinary traffic fires none.
- **Suricata is the signature engine (decided 2026-12-20).** SentryPi's 23 signatures in
  Suricata syntax (`config/suricata/rules/sentrypi.rules`, same SIDs, kinds and MITRE),
  an include file (`config/suricata/sentrypi.yaml`), `deploy/suricata/setup-suricata.sh`
  (installs, adds Emerging Threats Open, validates with `suricata -T` and restores on
  failure, systemd unit and daily rules update), Suricata sensor health in the SOC, and a
  CI job running every signature against the real Suricata. Snort 3 stays as an optional
  second engine with the same signatures. The simulated feed now replays real Suricata
  EVE alerts (`scripts/record_suricata_alerts.py`); `scripts/record_snort_alerts.py` and
  its recording are gone.
- **Zeek records the traffic.** Zeek's `conn`, `dns`, `http` and `ssl` logs become network
  events (new `network_events` table, kept `SENTRYPI_ZEEK_RETENTION_DAYS`, default 7): a
  searchable **Network activity** card in the SOC (`GET /api/v1/soc/network`) and **Network
  evidence (Zeek)** beside each alert (`GET /api/v1/soc/alerts/<id>/network`, 5 minutes
  either side, the same connection highlighted). `config/zeek/sentrypi.zeek` (JSON logs,
  home networks as local, certificate notices), `deploy/zeek/setup-zeek.sh`, a Zeek sensor
  row, real-Zeek tests in CI, and replayed Zeek logs on mock hardware.
- **MITRE ATT&CK library.** An offline copy of ATT&CK 20.1 (Enterprise and ICS: 810
  techniques, mitigations, groups, revoked IDs; `scripts/update_mitre_attack.py`, pinned by
  SHA-256). The SOC shows a coverage matrix (what SentryPi detects, what fired in 7 days)
  and each technique's description, mitigations, groups, rules and recent alerts
  (`GET /api/v1/soc/attack`, `/soc/attack/<id>`); alerts can be filtered by technique.
- **Threat-intel enrichment.** The CrowdSec, AlienVault OTX and AbuseIPDB connectors were
  built but never called. New alerts that name a public address (`src_ip`, `dst_ip`,
  `dest_ip`, `remote_ip`) are now looked up on a background thread, and a short summary
  (score, severity, provider categories; no raw responses) is added to the alert's evidence
  under `threat_intel` and to its history. A score of 75 or more sets `known_bad_address`,
  which the feed shows in both modes. Answers, including "unknown", are cached for a day,
  and lookups are capped per UTC day (`SENTRYPI_THREAT_INTEL_DAILY_LIMIT`, default 500).
  Nothing is looked up unless a provider is enabled with a key.
  `GET /api/v1/threatintel/status`, `GET /api/v1/threatintel/lookup/<ip>`.
- **Port scans from the dashboard.** *Check open ports* in the device drawer asks for a scan
  (`POST /api/v1/devices/<id>/portscan`), shows what will happen, and only scans after the
  owner confirms (`POST /api/v1/portscans/<id>/confirm`, single-use token, five-minute
  expiry). The scan runs in the background (`GET /api/v1/portscans/<id>`), is written to
  the audit log, and open services become an informational alert. Refused before ownership
  consent is recorded, and for fragile, scan-sensitive or undiscovered devices.
- **Backups in the appliance.** The System tab lists backups and can take, check and restore
  one; restoring needs the owner's password and takes a safety backup first
  (`/api/v1/backups`). A daily backup runs after `SENTRYPI_BACKUP_HOUR` (default 3) when
  `SENTRYPI_BACKUP_SCHEDULE_ENABLED` is on (default on in prod), kept for
  `SENTRYPI_BACKUP_RETENTION_DAYS` (default 14).
- **Alert lifecycle.** Alerts can be acknowledged, resolved, dismissed and reopened from the
  dashboard (`POST /api/v1/alerts/<id>/status`), with an optional note. Every change is
  recorded in `alert_history` (`GET /api/v1/alerts/<id>/history`). The feed shows open
  alerts by default, with a switch to show all. Migration `003_alert_status.sql`.
- **Alert mutes.** Dismissing an alert can mute the same rule on the same device for 1 hour,
  24 hours or 7 days (at most 30 days). Muted alerts are still stored, arrive as
  `suppressed`, and send no notification. Active mutes are listed in the System tab and can
  be lifted early (`GET /api/v1/alerts/mutes`, `DELETE /api/v1/alerts/mutes/<id>`).
- **Real network map.** The map used to plot device names at random positions because
  nothing produced country data. Internet traffic is now counted per public destination
  (last 24 h, capped at 5,000 destinations), grouped by country from the local GeoLite2
  database, and drawn on a world outline (Natural Earth, public domain). Home mode shows
  countries only; Pro mode adds the busiest addresses. Destinations are never looked up
  online. On the mock HAL, simulated destinations get simulated countries, labelled so.
  `GET /api/v1/map`. `maxminddb` is added to the `capture` extra: GeoLite2 support existed
  but its reader was never installed.
- **Blocklists refresh on their own.** The Tor, FireHOL level 1 and Hagezi lists are
  downloaded at startup when none are cached and then daily, on a background thread so the
  tick never waits on the network. A failed download keeps the previous list and is retried
  after an hour. `SENTRYPI_FEEDS_AUTO_REFRESH`, default on when `env=prod`, off in dev.
- **The 02:00 vulnerability scan runs.** `ScanScheduler` is now called from the tick and
  scans, on a background thread, devices that are past the 24-hour listen-only period, not
  fragile and not ignored, and only once ownership consent is recorded. Findings become
  alerts as with `POST /scan/run`. `SENTRYPI_SCAN_SCHEDULE_ENABLED`, default on when
  `env=prod`. The last run's summary is in `/api/v1/diagnostics` under `schedule`.
- **Owner device editing (FR-04).** `PATCH /api/v1/devices/<id>` sets a name of the
  owner's own (kept apart from the discovered hostname), labels, and the fragile flag. The
  owner's fragile choice is kept over the classifier and the 72-hour default. Each edit is
  written to the device's history. The device drawer has a form for it, and the browser
  test covers it. Schema migration `002_device_name.sql` adds the `name` column.
- **Log followers resume after a restart.** Snort, Suricata, Zeek and Pi-hole/AdGuard
  followers save their file and byte offset in `app_settings` and resume there, so alerts
  written while SentryPi was stopped are ingested once, with nothing replayed. A saved place
  older than 24 hours is ignored. When a log is rotated by renaming it in its directory,
  the old file's unread tail is read before the new file.
- **CI job `snort`:** builds Snort 3 from the pinned sources (cached by the build script's
  hash) and runs the real-Snort tests on every pull request, with no skips allowed. It is
  part of "CI result".
- **Browser test:** also covers a refused wrong password, monitoring consent, acknowledging
  an alert, the device drawer, a block request that is cancelled (nothing executed) and one
  that is confirmed (executed, in the activity log, audit chain verified), and the System tab.

### Changed in Stage 19C.1
- **Consent is asked for once more**, because its wording changed: Home and Professional explain the same rules in their own words.
- A device is scanned only with a permission of its own; `scan/run` answers 403 `scan_permission_required` without one.
- While SentryPi does not monitor, a device in the home cannot be blocked by address, only as a device.
- SentryPi does not monitor while the folder `permits/` next to its database cannot be written.
- `setup-suricata.sh`, `setup-snort.sh` and `setup-zeek.sh` install the engine, which then waits until there is consent.

### Changed in Stage 19C (requests that worked before and are refused now)
- `POST /bridge/activate` and `/bridge/deactivate` need `{"confirm": true}`.
- `POST /scan/run` and confirming a port scan answer 409 while another scan runs.
- A block that names a `device_id` is refused when the target is not that device's address, and a block is refused when
  the address has passed to another device before the confirmation.
- A JSON body that is not an object is answered with 400 (it was a 500), also an unknown field of a port scan.
- New passwords are limited to 72 bytes, which is what bcrypt reads (longer ones were a 500).
- Scans, port scan requests, bridge changes, backups and list refreshes are in the activity log.
  See `docs/architecture/AUTHORIZATION.md`.

### Changed
- `deploy/install.sh` no longer overwrites the installed version. It installs beside it, restarts the service, and
  the code belongs to root. An installation made by an earlier `install.sh` is left in place and can be gone back to.
- After a restore only the person who asked for it stays signed in, and open confirmations expire.
- `sentrypi.service` no longer passes `--host`, which had made the documented `SENTRYPI_HOST` ineffective. Without
  that setting the console listens on 127.0.0.1 as before.
- **Monitoring needs consent, and existing installations are asked again.** After this update SentryPi does not
  listen, read engine logs or scan until somebody signs in and confirms the wording of the report, which names
  co-owners and co-users. Consent can be withdrawn under System. Example data plays without it.
- **SR-20 is low when an address changes hands once**, as with DHCP. It is high when both machines are heard with the
  address, and for the gateway and protected addresses.
- **The display mode belongs to a login session**, not to the user. Tabs of one browser stay together.
- An action or a port scan is confirmed in the session that asked for it.
- The root helper refuses protected targets by itself. `sentrypi.service` no longer has `CAP_NET_ADMIN`.
- `rate_limit` on real hardware takes only 512 kbytes/s, the rate that is applied, for each device.
- **`SENTRYPI_HAL=lab` captures real traffic.** It used to replay a scripted scenario; set
  `SENTRYPI_LAB_REPLAY=1` for that. A simulated console now says so in a banner.
- SR-08 counts connections, not packets. Its limit (50 an hour) is unchanged.
- Devices without a name are shown as the manufacturer and the end of their MAC address.
- **Six existing rules now use the FYP report's limits and severities.** New device (SR-05)
  is info, was medium. Many addresses in a short time (SR-09) fires above 20 addresses in 5
  minutes whatever the number of attempts, and is high, was critical. DNS volume (SR-10) is
  200 lookups in 10 minutes, was 2,000 an hour. Blocklisted domain (SR-15) is critical, was
  high. Refused connections (SR-18) is 10 in a minute, was 50 in ten. The sixth, silence then
  a burst, is new as SR-31; SR-16 (silent for a day) stays.
- Scenario regression fails on an unexpected rule as well as a missing one.

### Fixed
- **A withdrawal of consent that could not be stored was forgotten by a restart**, and monitoring went on (OBS-19B-01).
- Zeek's setup and its five-minute timer started Zeek whether there was consent or not.
- Stopping SentryPi while its database could not be written left the shutdown half done.
- A damaged setup record in the database gave a 500 at sign-in.
- The Labeler workflow: GitHub blocks `pull_request_target` in public repositories.
- A database of a newer version is refused and left as it is, instead of being opened and written to (OBS-16D-09).
- A restore prepares and checks a copy before it replaces anything. A migration that failed half way through a
  restore used to leave the backup's database, with its older consent, in use.
- A restore no longer revives sessions that had ended or confirmations that had been used.
- All pending migrations are one transaction. Backups check references between records and the free space, are
  readable by their owner only, and remove what a crash left behind.
- **Blocking and slowing down an address now works on a real bridge.** The rules were in a table that
  bridged traffic does not pass. The helper's socket is reachable for the application, and the ruleset
  can be loaded again.
- An action counts as applied only when it is in the active rules. Interrupted and timed-out actions are
  settled at the next start. A website block without a running dnsmasq is an error.
- Port scans work without root, with ordinary connections (`nmap -sT`).
- A power cut during a database migration no longer prevents the next start. A stop signal shuts
  SentryPi down in order.
- The console could hang for up to 20 seconds after the live connection had ended.
- "MacBook", "OpenWrt" and Apple TVs are recognised.
- **A mode change that failed is no longer shown as done.** The console keeps the mode that the server
  has and says so. Other tabs follow a change.
- **A part missing from the page no longer stops the live updates** of the others.
- **Home mode gets no technical detail from the server**, in any answer or on the event stream. The
  page used to hide some of it.
- Failed requests are shown as unknown, not as zeros, empty lists or "All quiet".
- An expired session leads to the sign-in page, also in a tab that stayed open, and signing out takes
  everything off the page.
- "Block this device" works in Home mode.
- Explanations separate what SentryPi saw from what it can mean.
- SR-20 no longer takes address checks (ARP probes from 0.0.0.0) for a conflict.
- **A restart shortened long cooldowns** to 15 minutes, because the rules engine forgot its last
  alerts. It now looks them up, ignoring alerts that lie in the future after a clock correction.
- **Unreadable lines in Zeek, Pi-hole and AdGuard logs** no longer stop the tick and lose the lines
  read with them, and one Zeek record that cannot be stored no longer takes its batch along.
- **SR-09 and SR-28** counted malformed destinations as different addresses. They are left out;
  multicast and broadcast destinations still count.
- **Suricata alerts of two generators with the same signature id** suppressed and could overwrite
  each other.
- **SR-20 blamed the former holder of an address** when one of its ARP frames was read late. The
  time of the frames decides now, not the order in which they are read.
- **Repeated alerts were raised but not stored.** Storage waited 15 minutes, the last instant
  included, whatever the rule's own cooldown said. SR-05 and SR-21 (10 minutes) and seven
  15-minute rules lost repeats that way. A rule's `cooldown_s` now decides; no value changed.
- **SR-26 without an address.** Events with a missing, malformed or impossible destination were
  counted as connections to one address and could raise a critical alert. They are left out.
- **A late ARP frame could put a device's old address back.** The time of the claim is stored with
  the address (migration 006, one added column) and an older claim no longer replaces a newer one.
  An address handed from one device to another within one write is followed too.
- **Incomplete Suricata alerts** (no signature id, or no valid addresses for an IP packet) are
  refused and counted in `rejected` instead of stored as "Suricata signature". One unreadable line
  in a Suricata or Snort log no longer stops the tick and loses the lines read with it.
- **Counts went stale with several tabs open.** The severity counts are pushed instead of asked
  for, each page paces its reloads by what the API says is left of the 30 requests a minute, a
  refused reload is repeated, and hidden tabs close their event stream. The limit is unchanged.
- **A restart could give the router another device's address** when the first packet heard was
  one it had passed on. Only ARP changes a stored address now.
- **A clock that is set back** no longer moves `last_seen` back, stalls health checks, retention
  and training, adds repeated time to the hourly rules, or silences alerts until it has caught
  up. A suspended machine no longer reports every device as silent.
- A restart no longer raises "new device" (SR-05, SR-21) for devices that were already known.
- In a passive placement `/bridge/deactivate` and confirming or rolling back an old action are
  refused as well, and the bridge driver itself is replaced by one that does nothing.
- Without a temperature sensor, as on a virtual machine, the disk is watched all the same.
- `POST /api/v1/remediation/rollback` answers 400 instead of 500 for an action without a rollback.
- The landing page and the documentation no longer say that SentryPi always sits in the
  traffic's path and sees everything.
- **`last_seen` stayed at the time of discovery.** It now follows every frame a device sends and is
  saved every 15 seconds. This also caused false "silent device" alerts (SR-16) for verified
  devices that never stopped sending.
- **The Overview's severity counts went stale** until the page was reloaded. They are now fetched
  with the alert list, and use the same query as the SOC tab.
- The router was recorded with the address of the first internet server that answered.
- A device's address was never updated when it got a new lease.
- An announcement speaks only for the device that sent it. A DHCP message naming another client
  is ignored, so it cannot rename that device, make it look active or invent one, and mDNS and
  SSDP no longer change a device's address. Names behind a DHCP relay are therefore not read.
- Silence while SentryPi itself was off is no longer reported as a silent device.
- The self-protection report claimed a separate management interface without checking.
- **Live capture missed almost all traffic on a busy network.** It read 500 packets a tick
  and slowed down as traffic grew. The new driver reads the kernel's packet ring directly
  and merges each conversation's packets into one record a second, keeping packet and byte
  counts. Connection setup and teardown, DNS and ARP are still examined one by one. Dropped
  packets are counted in `capture` in `GET /api/v1/status` and logged.
- **Volume rules could not fire on real traffic.** A rule kept its last 20,000 packets per
  device, about 30 MB, so "500 MB in an hour" (SR-01), SR-02 and SR-17 were out of reach.
  Windows now cover their full time at any packet rate.
- **Most devices were not recognised in live traffic.** The driver wrote hardware addresses in
  lower case and the device list stores upper case, so alerts named an unknown device.
- **Capture stayed off if the bridge did not exist yet at startup,** or was recreated later.
  It now keeps retrying.
- Blocklist checks compared every recent contact with every list entry on every tick. They
  are now indexed.
- **Six rules could never fire on a Raspberry Pi.** The capture driver passed TCP flags as
  Scapy writes them ("S") and the rules looked for "SYN", so SR-04, SR-09, SR-13, SR-14,
  SR-18 and SR-19 were silent on real hardware. Only the simulator used the names.
- **SR-12 raised false critical alerts.** Addresses in steady use were counted again after
  every 15-minute rollup, so 130 addresses passed the 500-an-hour limit.
- **Attack traffic was learned as normal.** The traffic snapshot being collected when a rule
  fired was stored later and stayed in the training data. It is now excluded, also while a
  condition continues after its alert. SR-14 (unencrypted protocols, which includes ordinary
  web traffic) no longer excludes anything.
- **Inbound traffic was charged to the router.** Downloads, probes and refused connections
  now belong to the device that received them. A refusal is a reset that answers a
  connection attempt, not any reset.
- **Revoked ATT&CK technique.** T0839 (Module Firmware) was revoked by MITRE; the four
  behaviour rules that used it now name its replacement, T1693.002.
- In simulation the dashboard said "0s ago" for alerts from earlier simulated minutes:
  relative times used the browser's clock, which the simulated clock runs ahead of. They
  now use the appliance's clock (`now` in `/api/v1/status` and the SOC overview).
- Switching to Professional mode left the live event stream filtered for Home mode, so new
  alerts showed no rule ID or evidence until the page was reloaded. The stream now
  reconnects on a mode change. A burst of serious alerts now shows one counting toast
  instead of one toast each.
- Reloading the feed for every live alert (see below) sent one request per alert, so a
  scan of a few dozen alerts hit the API rate limit and showed "Too many requests". Feed
  and SOC reloads are now limited to one every 3 seconds, the SOC counters to one every
  10 seconds.
- The dashboard inserted the copy of an alert carried by a live `alert.new` event. When the
  event arrived after the owner had resolved that alert, its stale "new" status put the
  closed alert back in the open list (seen as an intermittent browser-test failure). The
  feed now reloads from the server on a new alert.
- Threat-intel lookups refused private addresses with a deny-list that let CGNAT
  (`100.64.0.0/10`), reserved and IPv4-mapped LAN addresses through. Only globally routable
  unicast addresses are sent now.
- The OTX connector appended the last pulse's tag list as a single tag, and raised
  `NameError` for an address with no pulses.
- The Nmap adapter read open ports from `ports`, but the HAL scanner reports them under
  `services`, so a scan never produced a finding.
- **SR-07 (FireHOL) never matched at runtime.** Blocklists were installed with
  `rules.blocklists.update()`, which skipped the network index, and FireHOL is almost all
  CIDR ranges. They now go through `RuleEngine.load_blocklists`, which indexes them.

### Removed
- `requirements.txt`: a hand-kept copy of `[project.dependencies]` that nothing installs
  from (`deploy/install.sh` and CI install from `pyproject.toml`; the audit uses
  `requirements.lock`). `check_deps.py` now checks only the lock.
- `freezegun` from the `dev` extra (no test uses it), and the `frontend/` ignores and mypy
  exclude left over from the dropped Next.js plan.
- Dead code nothing calls: `context.build_application`, `context.default_data_dir`,
  `hal.mock.generator.TrafficEvent`, `services.feeds.manager.FeedServiceReport`.
- `docs/history/sessions/` and `docs/history/ui/`: old session summaries and handoff notes
  that misreport the state of the project. They remain in git history.

### Security
- **Active scans follow one policy.** `POST /api/v1/scan/run` scanned without the recorded ownership
  consent and accepted any stored address, also a public one. Consent, the private LAN scope and
  a current address are now checked right before every scan, asked for or nightly, and a manual
  scan leaves out ignored and listen-only devices as documented. An empty or unreadable
  `device_id` is an error instead of a scan of every device. `SENTRYPI_SCAN_NETWORKS` narrows the scope.
- **A failed scan says so.** Any scanner error, timeout or unusable answer gives a report with
  `status: failed` and stores no finding; Nmap now has a deadline. Before, unexpected errors
  gave a 500 and a host that did not answer looked like one without open ports.
- **Protected targets.** The appliance, its gateway, broadcast and loopback addresses, the console's
  own name and `SENTRYPI_PROTECTED_TARGETS` can no longer be blocked or rate-limited.
- A confirmation or rollback can be applied only once, also when sent several times at the same
  moment. `GET /api/v1/remediation/pending` no longer contains the confirmation tokens.
- An `Authorization` header other than the session's own token no longer switches off the CSRF check
  of a request that is authenticated by the session cookie.
- Enforcement failures of any kind are answered with an error and audited; a failed rollback or
  bridge removal used to answer 200. Wrong remediation parameters give 400 instead of 500.
- **GeoIP no longer goes online.** Without a GeoLite2 file, `GET /api/v1/geoip/<ip>`
  sent public addresses to ip-api.com over plain HTTP, revealing which hosts the household
  talks to. All location lookups are now local only; without GeoLite2 they return
  "unknown". The resolver's `session` and `enabled` arguments are removed.
- **Nmap adapter:** the "LAN only" check used Python's `is_private`, which also accepts
  255.255.255.255, 240.0.0.0/4, 0.0.0.0/8, documentation ranges and the NAT64 local-use
  prefix 64:ff9b:1::/48 (which a NAT64 gateway translates to internet hosts). Targets now
  have to be in an explicit allow-list (RFC 1918, CGNAT, IPv6 ULA). The injected
  `FragileClassifier` is now consulted, so a scan-sensitive device that was never flagged
  by hand is refused, and an address that is not a discovered device is refused because its
  fragility cannot be judged. Expired consent requests are forgotten.

### Fixed
- **Dashboard:** nothing in the device drawer could be clicked, so no block, rate limit or
  trust action could be requested from the UI. The drawer's backdrop shared the modal layer
  and sat above the drawer; it now sits below it. Found by the extended browser test.
- **Backup restore:** the pre-restore safety backup ran retention, which deleted the backup
  being restored when it was older than `retention_days`; the restore then failed and the
  backup was gone. Retention now never prunes the backup being restored.
- **Suricata:** a signature re-firing on the same flow after the cooldown overwrote the
  first alert (and its acknowledgement), and two alerts without a `flow_id` in the same
  second collided. Alert IDs now include the event time, or are random without a flow.
- `python -m sentrypi.sim.runner <scenario>` no longer crashes with "unable to open database
  file" in a fresh checkout; it creates `./data/` as the server does.
- **Zeek:** no longer crashes the application tick on Zeek's default JSON (epoch-number
  timestamps), and reads Zeek's real `id.orig_h`/`id.resp_h` keys. Only `notice.log` now
  becomes alerts; `conn`/`dns`/`http`/`ssl`/`files` records used to raise one alert per
  connection. `SENTRYPI_ZEEK_LOG_FILES` now defaults to `["notice.log"]`. Existing notices
  are not replayed on restart.
- **Pi-hole / AdGuard Home:** alerts on **blocked** lookups, including from LAN clients.
  Before, every query from a private address was dropped, so it never alerted in a home
  network. Reads Pi-hole v5 and v6 text logs and AdGuard Home's JSON query log. The default
  log path is now `/var/log/pihole/pihole.log`. The log is not replayed on restart.
- **Zeek and Pi-hole / AdGuard log reading:** a line read while the tool was still writing
  it was consumed as malformed and its alert lost, and Zeek noticed rotation only when the
  new file was smaller than the old read position. Both now follow their logs with the
  shared `LineTailer` (complete lines only, rotation by inode), as Snort and Suricata do.
  The tailer now counts its position in bytes on a binary handle, so CRLF line endings and
  invalid UTF-8 no longer shift it, and reads at most 4 MiB per poll.
- **Suricata:** alerts keep Suricata's event time instead of the time SentryPi read them.
- **Snort 3:** alerts keep Snort's event time (`seconds`, or either Snort timestamp
  layout), and are named and graded from `msg`/`priority` when Snort writes them. A restart
  no longer re-reads the whole alert log, partial lines are no longer lost, and ingestion
  no longer requires the Snort binary on the SentryPi host.

### Added
- **Snort 3 deployment:** `deploy/snort/build-snort3.sh` builds LibDAQ 3 and Snort 3 from
  source (Snort 3 has no Debian package); `deploy/snort/README.md` gives the setup steps;
  `config/snort/sentrypi.lua` configures Snort 3 for SentryPi; `config/snort/rules/sentrypi.rules`
  holds starter rules. `tests/integration/test_snort_real.py` runs the real Snort binary. The build script pins each release tag to a reviewed commit and refuses to build from
  any other commit.

### Changed
- **Snort 3 is the primary IDS.** `config/snort/snort.conf.example` and the other Snort 2
  syntax examples were removed. `deploy/systemd/snort.service.example` was rewritten: it
  silently dropped its CPU and memory limits (`${VAR:-default}` is not systemd syntax), ran as root, and blocked LuaJIT with
  `MemoryDenyWriteExecute`. `SENTRYPI_SNORT_CONFIG` now defaults to
  `/usr/local/etc/snort/snort.lua`.
- **Documentation:** one current status page, `docs/STATUS.md`. Superseded roadmaps,
  status reports, audits and session hand-offs moved to `docs/history/`, with an index of
  which claims are out of date.
- **Repository layout:** `archive/` removed (42 throwaway session scripts and two replaced CI
  helpers, none referenced anywhere). They remain in git history.

## [0.2.0] - Unreleased

The first version prepared for tagging. It follows a full repository audit (PRs #9–#13).
The focus is correctness of features that had been merged without working tests, plus a CI
pipeline that tells the truth.

### Security
- **Rate limiting:** `X-Forwarded-For` is honoured only when the direct peer is a
  configured trusted proxy. Previously any LAN client could spoof the header to bypass the
  login rate limit (FR-19). (#10)
- **Nmap adapter:** consent is now a real two-step operator gate, with tokens that are
  single-use, expiring, and bound to one target and port list. Previously `scan()`
  approved its own request. Targets are restricted to private LAN addresses; previously
  only *public* addresses were accepted. Fragile devices are refused, whether flagged by
  the `fragile` attribute or by trust state. The adapter is not yet wired into the
  application. (#10)
- **OTA:** the updater no longer falls back to "any `*.tar.gz`" release asset, which
  would have selected the Python sdist as an appliance image. (#10)
- **SSE tickets** are 256-bit random tokens and cannot outlive their session. (#10)
- `UserRepo.update` accepts only allowlisted column names (defence in depth, Bandit B608). (#10)

### Fixed
- **The dashboard was unusable after login.** In every browser, the forced first-login
  password change failed with "CSRF token missing or mismatched". `f0df5aa` moved the
  session into an HttpOnly cookie and dropped `token` from the login response, but
  `app.js` still expected a bearer token and never sent `X-CSRF-Token`. The dashboard now
  follows the cookie + double-submit CSRF contract. It no longer stores a credential in
  `localStorage` or puts one in the SSE URL, and sign-out revokes the server session.
  Traffic-map markers were blocked by the CSP and are now styled through the CSSOM. Found
  with a new headless-Chrome test. (#10)
- On Windows, opening a non-database file leaked the SQLite connection and kept the file
  locked. Found by the Windows CI cell. (#10)
- **Backup and restore** (`sentrypi.services.backup`) rewritten. The previous version could
  not work:
  - its archives were invisible to listing;
  - its metadata was never written;
  - it verified the audit log with a different hash algorithm, so every real log failed;
  - its restore `INSERT` had 14 columns but 13 placeholders.

  The rewrite uses SQLite's online backup API with an in-place restore, a SHA-256 sidecar,
  optional scrypt + AES-256-GCM encryption, a preview/confirm restore with a safety backup,
  and an audit entry. It is still a library only, with no API, UI or CLI. (#10)
- **Suricata ingestion** is now wired into the application (`SENTRYPI_SURICATA_ENABLED=1`).
  The previous adapter filtered on `event` instead of EVE's `event_type`, so it would have
  discarded every real record. It is now a thin bridge between the tested `EveTailer` and
  `AlertPipeline.handle_suricata`, and only `alert` records become alerts. (#10)
- **SSE ticket authentication** (opt-in) never worked, because tickets were written to a
  repository without a `set` method. (#10)
- **Scenario replay is timezone-independent.** The time-of-day rules SR-17 and SR-21 read
  the host's local hour, so the scenario oracle passed in UTC+5 and failed on UTC CI
  runners. A new optional `Settings.timezone` (default: host local time) fixes this, and
  the harness pins UTC. (#9)
- A Zeek record with an unparsable timestamp produced an alert with `ts=None`; it now
  falls back to ingest time. (#10)

### Changed
- **Version source:** `sentrypi.__version__` is the single source; `pyproject.toml`
  reads it dynamically. (#13)
- **Release workflow:** the draft release carries a CycloneDX SBOM, takes its notes
  from this changelog, and is marked as a pre-release for `0.x` and `aN`/`bN`/`rcN`
  versions. (#13)
- **CI** is strict:
  - zero ruff and mypy findings (previously tolerated through baselines);
  - pip-audit fails on any known vulnerability (previously hidden by `|| true`);
  - Bandit (medium and above) and Gitleaks (full history, with a negative control) are
    new;
  - the coverage floor rose from 75% to 78%;
  - a new `e2e` job drives the dashboard in headless Chrome;
  - CI runs on every pull request and on pushes to `main` and `development`.

  (#12)
- **CI** also runs on pushes to `muneeb_main`; lints every workflow with actionlint and
  audits it with zizmor; tests the primary Python 3.11 cell against the exact versions in
  `requirements.lock`; and Dependabot waits 7 days before proposing a new release. (#17)
- `requirements.lock` is now a universal lock of the full transitive closure (54 pins).
  `requirements.txt` gains `cryptography`, which was imported but undeclared there. (#12)
- **Repository layout:** root scratch scripts moved to `archive/` and session reports to
  `docs/reports/history/`; `docs/` is grouped by purpose. No files were deleted. (#11)
- `NmapAdapter.scan()` requires `consent_token=`. This breaks the module's API, but it
  has no callers in the repository. (#10)
- `BackupService.restore(confirm=False)` is now a side-effect-free preview. (#10)

### Restored
- The 608-line API integration suite deleted in `40d551c`. It covers T-AU-01, T-AU-04,
  OQ-05, FR-19, T-UI-02, T-OB-01, T-RM-\* and cross-origin refusal. (#9)
- The original built-in scenario definitions, edited in `d2c3a76`. (#9)

### Removed
- The unused `suricata_outputs` setting. `extra="ignore"` means an old value in `.env`
  is harmless. (#10)

### Known limitations
- **No hardware validation:** nothing has been validated on a physical Raspberry Pi 5
  (`docs/testing/HARDWARE_VALIDATION_PLAN.md`; every item is UNVERIFIED).
- **Libraries with no runtime path:** OTA update, backup/restore and the Nmap adapter are
  libraries that no runtime path invokes. The threat-intel manager is instantiated but
  never queried.
- **Unsigned releases:** do not point the OTA updater at them.

## [0.1.0] - never tagged

The state of `main` at `ce151f7` (2026-12-06), reconstructed from the commit history.

### Added
- Appliance MVP (`074b983`):
  - Flask API and a static dashboard with Layman and Professional modes;
  - single-account authentication with bcrypt, JWT sessions, TOTP and a recovery key;
  - a static rules engine (SR-01…SR-21) with MITRE mapping;
  - Isolation Forest anomaly detection;
  - device discovery with fragile-device classification;
  - two-phase remediation with a hash-chained audit log;
  - a hardware abstraction layer with mock, lab and real bundles, plus a scenario
    simulator;
  - ntfy notifications, an LLM translation worker (templates or llama.cpp), and
    vulnerability scanning with CVE lookup.
- GitHub Actions CI and draft-release workflows (`1ce3229`, `3554fae`, `4ab52a4`).
- Runtime and security hardening (`13b50d0`), lab nftables namespace isolation and
  IPv6 MAC-block fixes (`2dd59ac`…`65a83b5`, PR #5), and secured socket feeds (`4e34924`).
- Snort and Zeek adapters, threat intelligence, a TLS reverse-proxy configuration, and
  production security settings (`f0df5aa`).
- Backup service, DNS-security and monitoring adapters, and the Nmap adapter (`31b3bb8`).
  The backup service and Nmap adapter were defective; see 0.2.0.
- Suricata adapter and OTA asset naming (`40d551c`). Defective; see 0.2.0.

### Regressions introduced in this period (all addressed in 0.2.0)
- `40d551c` deleted the API integration suite and `d2c3a76` edited scenario inputs. Both
  were done to make CI pass, and CI stayed red on every run from `3daf595` to `ce151f7`.
