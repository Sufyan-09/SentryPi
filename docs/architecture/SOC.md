# SOC view and detection rules

The SOC tab is SentryPi's live security-monitoring console. It appears only in
**Professional** mode, because it is made of the technical detail that Home mode withholds
(rule IDs, MITRE techniques, addresses, raw evidence). Its API refuses Home-mode sessions
with `403 pro_mode_required`.

Who does what (decided 2026-12-20):

| Engine | Job | In the SOC |
|---|---|---|
| **Suricata** | signature detection: SentryPi's 23 signatures plus Emerging Threats Open | alerts (`deploy/suricata/`) |
| **Zeek** | records the traffic: connections, DNS, web requests, TLS sessions; its own notices | network events and the evidence beside each alert; notices become alerts (`deploy/zeek/`) |
| Behaviour rules SR-01 to SR-32 | a device's traffic over time | alerts |
| Behaviour learning | per-device anomaly models | alerts |
| Snort 3 | optional second engine running the same signatures | alerts (`deploy/snort/`) |

## What it shows

| Part | Source | Updates |
|---|---|---|
| Counters: open alerts, critical, high, total, last 5 minutes, sensors working | `GET /api/v1/soc/overview?window=1h\|6h\|24h\|7d` | 1.5 s after any new alert, and every 30 s |
| Alerts over time (critical / high / medium and lower), with a table view | same | same |
| Sensors: behaviour rules, Suricata, Snort 3, Zeek, behaviour learning | same | same |
| Live alerts table with search and filters (severity, engine, kind, status, MITRE technique) | `GET /api/v1/soc/alerts` for history, then the event stream (`alert.new`, `alert.updated`) | live; **Pause** holds new rows and counts them |
| Alert detail: rule, kind, MITRE technique and tactic, device, traffic, evidence, **network evidence (Zeek)**, history, actions | the alert, `GET /api/v1/soc/rules`, `GET /api/v1/soc/alerts/<id>/network`, `GET /api/v1/alerts/<id>/history` | live |
| By kind of activity, most frequent rules, most affected devices | overview | as counters |
| **Network activity**: Zeek's records, searchable by text, address and kind | `GET /api/v1/soc/network` | with the counters |
| Detection rules: every rule with its kind, severity, MITRE, hits in 24 h and 7 days, state | `GET /api/v1/soc/rules` | with the counters |
| **MITRE ATT&CK coverage**: Enterprise and ICS matrices, techniques SentryPi detects, which fired in 7 days; a technique's description, mitigations, groups, rules and recent alerts | `GET /api/v1/soc/attack?domain=enterprise\|ics`, `GET /api/v1/soc/attack/<technique>` | with the counters |

Acknowledge, resolve, dismiss (with an optional mute) and reopen work from the detail panel
and use the same alert-lifecycle API as the Overview feed. Clicking a rule anywhere lists
only that rule's alerts; clicking a technique ID opens it in the ATT&CK view.

**Respond** in the detail panel offers *Isolate device* (block its hardware address) when
the alert names a device, and *Block &lt;address&gt;* when the traffic has an outside party
(an IPv4 address that is not private, loopback, link-local or multicast). Both use the
device drawer's REQUEST → CONFIRM → EXECUTE → AUDIT flow: nothing is applied until the
confirmation dialog is accepted, and the activity log links the action to the alert.
SentryPi still never blocks on its own.

### Network evidence (Zeek)

Zeek's `conn`, `dns`, `http` and `ssl` logs are stored as network events
(`network_events` table, migration 004; kept `SENTRYPI_ZEEK_RETENTION_DAYS`, default 7
days). For an alert, `GET /api/v1/soc/alerts/<id>/network` returns the events on the
alert's addresses (its device's address when it names none) within 5 minutes either side
(`?minutes=` up to 60). Events from the same connection (both addresses, and a port when
the alert has one) are marked `matches_alert`, listed first and highlighted. Records of
one connection share Zeek's `uid`, so `GET /api/v1/soc/network?uid=` joins a connection
with its HTTP request or TLS session.

### Sensors

| Sensor row | What it checks |
|---|---|
| Suricata IDS, Snort 3 IDS | ingestion on; alert log present; the engine's process visible (asked of the HAL; `crit` if not running); the installed `sentrypi.rules` is byte-identical to SentryPi's copy (`warn` if outdated or missing: rerun the setup script); size of the extra ruleset (Emerging Threats, Snort community) |
| Zeek network capture | ingestion on; network events in the last 5 minutes; `warn` after 15 minutes without any; `crit` if no `zeek` process |
| Behaviour rules, learning | rules active vs. waiting for a data set; device models |

Each row also has a `service_state` with its `counters` and `last_error`; `GET /api/v1/services` gives
the same for both modes. `operational` needs evidence: a visible process or recent records. Without
it the state is `unverified`. Refused or unreadable records make an engine `degraded` for an hour.

What the engine itself is doing, and what consent means for it: [`IDS_LIFECYCLE.md`](IDS_LIFECYCLE.md).

### Without a Pi: the simulated feed

On mock hardware the command line (`sentrypi`, `python -m sentrypi.app`) replays output
recorded from the real Suricata and Zeek, so the SOC view can be developed and
demonstrated without a Pi or an attack. `sentrypi.sim.ids_replay`:

* appends Suricata EVE alerts from `config/suricata/sim/recorded_eve.jsonl` to
  `data/sim/suricata/eve.json` (about one attack every 10 simulated minutes; scans and
  brute force arrive as short bursts);
* writes the Zeek records of the same attack capture (`config/zeek/sim/recorded_zeek.jsonl`)
  on the same addresses and times, so the alert's network evidence works, and ordinary
  home traffic every 2 simulated minutes;
* sets the time to the simulated clock and replaces the recording's home addresses by
  known devices.

The ordinary Suricata and Zeek adapters follow those files, so everything after them is
the production path. The sensor rows say "simulated".

* Turn it off with `--no-sim-ids` or `SENTRYPI_SIM_IDS=0`. Tests and `create_app()` leave it
  off unless asked. It refuses to start with lab or real hardware.
* The recordings are produced, not written: `python scripts/record_suricata_alerts.py`
  and `python scripts/record_zeek_traffic.py` run the real engines on each rule's
  capture. `tests/unit/test_ids_replay.py` fails when a rule changes and a recording
  does not.

### Alerts from rules SentryPi did not write

Emerging Threats and community alerts and Zeek notices carry no `# @soc` line. They get a
kind from the engine's own classification (Suricata `category`, Snort `class`, Zeek `note`
such as `SSH::Password_Guessing` or any `Scan::` notice), and a default MITRE technique
only where the kind has one clear technique (scanning T1046, password guessing T1110,
exploits T1190, denial of service T0814). Unknown classifications are left without a kind
rather than guessed.

The view reuses the dashboard's single event stream (no second connection).

## MITRE ATT&CK library

`config/mitre/attack.json.gz` is an offline copy of ATT&CK (Enterprise and ICS, release
20.1: techniques, tactics, mitigations, groups, revoked IDs), built from MITRE's STIX data
by `python scripts/update_mitre_attack.py` (pinned by SHA-256). Nothing is fetched at run
time. Revoked IDs resolve to their replacement (T0839 is now T1693.002, *Modify Firmware:
Module Firmware*). `config/mitre_map.yaml` is only a fallback when the library is missing.

## Detection rules

* **Signatures** 1000001 to 1000042 (`config/suricata/rules/sentrypi.rules`, 23 rules):
  single packets and connections, such as exploits, brute force, botnet and tunnelling
  traffic. `config/snort/rules/sentrypi.rules` holds the same signatures in Snort 3
  syntax for the optional second engine; a test keeps the two files in step.
* **Behaviour rules** SR-01 to SR-32 (`config/static_rules.yaml`): the FYP report's 21, marked
  `report_rule: N`, and 11 of SentryPi's own. The report's thresholds and severities are
  used as written; a test fails if one changes.

| Kind | Signatures | Behaviour rules |
|---|---|---|
| Reconnaissance and scanning | NULL scan, Xmas scan, port scan from outside, UPnP probe from the internet | SR-09, SR-13 |
| Password guessing and default logins | SSH brute force, Telnet and RDP from the internet, `admin:admin` web login | |
| Exploit attempts | Log4Shell, Shellshock, directory traversal, command injection | |
| Infected device behaviour | outbound Telnet (Mirai), malware dropper (`/bin/busybox`), outbound SSH brute force, crypto mining | SR-12, SR-25, SR-27 |
| Contact with attacker infrastructure | backdoor/IRC ports, Tor relay ports, `.onion` lookups | SR-04, SR-06, SR-07, SR-15, SR-22, SR-26 |
| Data leaving the network | oversized ICMP (tunnel) | SR-01, SR-03, SR-11, SR-17, SR-32 |
| Spreading inside the network | internal port sweep, SMB to the internet | SR-23 |
| Impersonation on the local network | | SR-20 |
| Unreviewed devices | | SR-05, SR-08, SR-21 |
| Unusual activity | | SR-02, SR-10, SR-18, SR-19, SR-29, SR-31 |
| Denial of service | | SR-24, SR-28 |
| Device availability | | SR-16 |
| Risky configuration | FTP password in clear text | SR-14, SR-30 |

Severity of a signature comes from its `priority` (1 critical, 2 high, 3 medium, 4 low).

### How a signature gets its kind and MITRE techniques

Each rule in `sentrypi.rules` has a comment line above it that the engine ignores and
SentryPi reads:

```
# @soc category=exploitation mitre=T1190
alert http any any -> $HOME_NET any (msg:"SENTRYPI Log4Shell exploit attempt (jndi lookup)"; ...)
```

`services/soc/catalog.py` parses these at start-up. The alert pipeline then sets the
alert's MITRE techniques and `evidence.soc_category`. A rule without this line, with an
unknown category, or with a duplicate SID stops SentryPi from starting, so an alert is
never quietly left without a kind.

### Adding a rule

1. Add the rule to `config/suricata/rules/sentrypi.rules` (and its Snort 3 form to
   `config/snort/rules/sentrypi.rules`) with the next free SID, a `priority`, and a
   `# @soc` line. MITRE IDs must exist in the ATT&CK library.
2. Add a packet case for it to `RULE_CASES` in `tests/integration/attack_pcaps.py`.
   `test_every_sentrypi_rule_has_a_case` fails until you do.
3. Run `pytest -m suricata` (and `-m snort`, `-m zeek`). They check that the engine
   accepts the file, that the new rule fires on its packets and on nothing else, that
   ordinary home traffic fires no rule, and that Zeek records the capture. CI runs the
   same tests.
4. Run `python scripts/record_suricata_alerts.py` and `python scripts/record_zeek_traffic.py`
   to refresh the simulated feed's recordings.
5. On the Pi, rerun `sudo bash deploy/suricata/setup-suricata.sh`: it installs the new
   file, validates it with `suricata -T` (putting the old file back if Suricata rejects
   it) and restarts Suricata. Until then the Suricata sensor reports the installed rules
   as outdated.

A behaviour rule is a YAML entry in `config/static_rules.yaml`; give it a `category`.

## Known limits

* Signatures and Zeek are tested against crafted packets, not yet against live traffic on
  a Pi. Thresholds may need tuning for a busy network, and Zeek's CPU use on a Pi under
  load is not measured yet.
* Rule thresholds are edited in the files, not from the dashboard.
* The catalogue lists the rule file SentryPi ships in `config/`; when the Pi's installed
  copy differs, the sensor row says so, but the catalogue still lists SentryPi's version.
* Process checks see processes in SentryPi's own PID namespace only; an engine in a
  container shows as "process not visible from here".
* Response actions block IPv4 addresses only (the remediation service's limit).
* AI-assisted triage and report generation are planned for later and not built.
