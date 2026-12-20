# SOC view and detection rules

The SOC tab is SentryPi's live security-monitoring console. It appears only in
**Professional** mode, because it is made of the technical detail that Home mode withholds
(rule IDs, MITRE techniques, addresses, raw evidence). Its API refuses Home-mode sessions
with `403 pro_mode_required`.

## What it shows

| Part | Source | Updates |
|---|---|---|
| Counters: open alerts, critical, high, total, last 5 minutes, sensors reporting | `GET /api/v1/soc/overview?window=1h\|6h\|24h\|7d` | 1.5 s after any new alert, and every 30 s |
| Alerts over time (critical / high / medium and lower), with a table view | same | same |
| Sensors: behaviour rules, Snort 3, Suricata, Zeek, behaviour learning | same | same |
| Live alerts table with search and filters (severity, engine, kind, status) | `GET /api/v1/soc/alerts` for history, then the event stream (`alert.new`, `alert.updated`) | live; **Pause** holds new rows and counts them |
| Alert detail: rule, kind, MITRE technique and tactic, device, traffic, evidence, history, actions | the alert, `GET /api/v1/soc/rules`, `GET /api/v1/alerts/<id>/history` | live |
| By kind of activity, most frequent rules, most affected devices | overview | as counters |
| Detection rules: every rule with its kind, severity, MITRE, hits in 24 h and 7 days, state | `GET /api/v1/soc/rules` | with the counters |

Acknowledge, resolve, dismiss (with an optional mute) and reopen work from the detail panel
and use the same alert-lifecycle API as the Overview feed. Clicking a rule anywhere lists
only that rule's alerts.

**Respond** in the detail panel offers *Isolate device* (block its hardware address) when
the alert names a device, and *Block &lt;address&gt;* when the traffic has an outside party
(an IPv4 address that is not private, loopback, link-local or multicast). Both use the
device drawer's REQUEST → CONFIRM → EXECUTE → AUDIT flow: nothing is applied until the
confirmation dialog is accepted, and the activity log links the action to the alert.
SentryPi still never blocks on its own.

### Sensors

| Sensor row | What it checks |
|---|---|
| Snort 3 IDS | ingestion on; alert log present; a `snort` process visible (asked of the HAL; `crit` if Snort is not running); the installed `sentrypi.rules` is byte-identical to SentryPi's copy (`warn` if outdated or missing: rerun `deploy/snort/setup-snort.sh`); size of the community ruleset when installed |
| Suricata, Zeek | ingestion on and log present |
| Behaviour rules, learning | rules active vs. waiting for a data set; device models |

### Without Snort: the simulated feed

On mock hardware the command line (`sentrypi`, `python -m sentrypi.app`) replays alerts
recorded from the real Snort 3 binary, so the SOC view can be developed and demonstrated
without a Pi or an attack. `sentrypi.sim.ids_replay` appends lines from
`config/snort/sim/recorded_alerts.jsonl` to `data/sim/snort/alert_json.txt` at random
intervals of simulated time (about one attack every 10 simulated minutes; scans and
brute force arrive as short bursts), with the time set to the simulated clock and the
recording's home addresses replaced by known devices. The ordinary Snort adapter follows
that file, so everything after it is the production path. The sensor row says
"simulated".

* Turn it off with `--no-sim-ids` or `SENTRYPI_SIM_IDS=0`. Tests and `create_app()` leave it
  off unless asked. It refuses to start with lab or real hardware.
* The recording has one alert per signature and is produced, not written:
  `python scripts/record_snort_alerts.py` runs Snort on each rule's test pcap.
  `tests/unit/test_ids_replay.py` fails when a rule changes and the recording does not.

### Alerts from rules SentryPi did not write

Community-ruleset Snort alerts, Suricata alerts and Zeek notices carry no `# @soc` line.
They get a kind from the engine's own classification (Snort `class`, Suricata
`category`, Zeek `note` such as `SSH::Password_Guessing` or any `Scan::` notice), and a
default MITRE technique only where the kind has one clear technique (scanning T1046,
password guessing T1110, exploits T1190, denial of service T0814). Unknown
classifications are left without a kind rather than guessed.

The view reuses the dashboard's single event stream (no second connection). Changing mode
now reconnects the stream, because the server filters it by the mode the session had when
it connected: before this, alerts arriving after a switch to Professional mode had no
rule ID or evidence until the page was reloaded.

## Detection rules

Two engines raise rule alerts. Each rule has a **kind** (the categories below) and MITRE
ATT&CK techniques, shown on every alert.

* **Behaviour rules** SR-01 to SR-21 (`config/static_rules.yaml`): a device's traffic over
  time, such as volume, fan-out, scans, new devices and contact with blocklisted hosts.
* **Snort 3 signatures** 1000001 to 1000042 (`config/snort/rules/sentrypi.rules`, 23
  rules): single packets and connections, such as exploits, brute force, botnet and
  tunnelling traffic.

| Kind | Snort 3 signatures | Behaviour rules |
|---|---|---|
| Reconnaissance and scanning | NULL scan, Xmas scan, port scan from outside, UPnP probe from the internet | SR-09, SR-13 |
| Password guessing and default logins | SSH brute force, Telnet and RDP from the internet, `admin:admin` web login | |
| Exploit attempts | Log4Shell, Shellshock, directory traversal, command injection | |
| Infected device behaviour | outbound Telnet (Mirai), malware dropper (`/bin/busybox`), outbound SSH brute force, crypto mining | SR-12 |
| Contact with attacker infrastructure | backdoor/IRC ports, Tor relay ports, `.onion` lookups | SR-04, SR-06, SR-07, SR-15 |
| Data leaving the network | oversized ICMP (tunnel) | SR-01, SR-03, SR-11, SR-17 |
| Spreading inside the network | internal port sweep, SMB to the internet | |
| Impersonation on the local network | | SR-20 |
| Unreviewed devices | | SR-05, SR-08, SR-21 |
| Unusual activity | | SR-02, SR-10, SR-18, SR-19 |
| Device availability | | SR-16 |
| Risky configuration | FTP password in clear text | SR-14 |

Severity of a Snort signature comes from its `priority` (1 critical, 2 high, 3 medium,
4 low).

### How a Snort rule gets its kind and MITRE techniques

Snort's alert output names the rule but not what kind of attack it is. Each rule in
`sentrypi.rules` therefore has a comment line above it that Snort ignores and SentryPi
reads:

```
# @soc category=exploitation mitre=T1190
alert tcp any any -> $HOME_NET any ( msg:"SENTRYPI Log4Shell exploit attempt (jndi lookup)"; ... )
```

`services/soc/catalog.py` parses these at start-up. The alert pipeline then sets the
alert's MITRE techniques and `evidence.soc_category`. A rule without this line, with an
unknown category, or with a duplicate SID stops SentryPi from starting, so an alert is
never quietly left without a kind.

### Adding a rule

1. Add the rule to `config/snort/rules/sentrypi.rules` with the next free SID, a
   `priority`, and a `# @soc` line. MITRE IDs must exist in `config/mitre_map.yaml`.
2. Add a packet case for it to `RULE_CASES` in `tests/integration/test_snort_real.py`.
   `test_every_sentrypi_rule_has_a_case` fails until you do.
3. Run `pytest -m snort` (needs Snort 3, `deploy/snort/build-snort3.sh`). It checks that
   Snort accepts the file, that the new rule fires on its packets and on nothing else, and
   that ordinary home traffic fires no rule. CI runs the same tests in the `snort` job.
4. Run `python scripts/record_snort_alerts.py` to refresh the simulated feed's recording.
5. On the Pi, rerun `sudo bash deploy/snort/setup-snort.sh`: it installs the new file,
   validates it with `snort -T` (putting the old file back if Snort rejects it) and
   restarts Snort. Until then the SOC's Snort sensor reports the installed rules as
   outdated.

A behaviour rule is a YAML entry in `config/static_rules.yaml`; give it a `category`.

## Known limits

* Snort signatures are tested against crafted packets, not yet against live traffic on a
  Pi. Thresholds (`detection_filter`) may need tuning for a busy network.
* Rule thresholds are edited in the files, not from the dashboard.
* The catalogue lists the rule file SentryPi ships in `config/`; when the Pi's installed
  copy differs, the Snort sensor row says so (see Sensors), but the catalogue still lists
  SentryPi's version.
* The Snort process check sees processes in SentryPi's own PID namespace only; Snort in a
  container shows as "process not visible from here".
* Response actions block IPv4 addresses only (the remediation service's limit).
