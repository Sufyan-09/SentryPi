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
4. Copy the file to the Pi's rule directory and reload Snort (`deploy/snort/README.md`).

A behaviour rule is a YAML entry in `config/static_rules.yaml`; give it a `category`.

## Known limits

* Snort signatures are tested against crafted packets, not yet against live traffic on a
  Pi. Thresholds (`detection_filter`) may need tuning for a busy network.
* Rule thresholds are edited in the files, not from the dashboard.
* Snort reports the rule file SentryPi ships in `config/`; if the Pi's installed copy is
  older, the catalogue can name rules Snort is not running.
