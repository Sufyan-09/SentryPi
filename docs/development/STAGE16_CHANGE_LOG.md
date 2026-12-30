# Stage 16 change log

Cumulative record of the controlled corrections made after the independent tests of commit
`afd496b3528913f1c6704ae8332e0b0d800b950e`. Every correction here is **awaiting independent
verification**. None is closed, merged or deployed.

`DEF-…` and `OBS-…` are the identifiers of the independent defect register and are never changed.
`DEV-16x-nn` marks a weakness that development found during Stage 16; the number is permanent.

| Stage | Commits | Subject |
|---|---|---|
| 16A | `74e5dca`, `3bfe4a4` | Scanner and remediation security |
| 16B | `4f71621` | Core application corrections |
| 16B.1 | `295b5e3` | Follow-up corrections |
| 16C | `892b926`, `d09df6f` | Dashboard corrections, and DEV-16B-08 |
| 16D | `3b11c1c`, `bbaf71d`, `9078f7c`, `ec5c446` | Mode per session, architecture and capability review, bounded corrections |
| 16D.1 | `d530187` to `2b05302` | Consent to monitoring, SR-20 on address reassignment, router and update design |
| 16D.1 amendment | The commits after `2b05302` | A switch for the Isolation Forest, off by default |

## Findings of the independent register

| ID | Stage | State |
|---|---|---|
| DEF-14B-01 manual scan without consent | 16A | Corrected, awaiting independent verification |
| DEF-14B-02 scan outside the private LAN | 16A | Corrected, awaiting independent verification |
| DEF-14B-03 scanner errors escape | 16A | Corrected, awaiting independent verification |
| OBS-14C-01 combined remediation assertion | 16A | **Unresolved** until the assertion that failed is identified and independently retested. No bypass was found |
| OBS-12B3A-01 cooldown differs from persistence | 16B | Corrected by the policy Lupin chose on 2026-12-29, awaiting independent verification |
| DEF-12B3B-01 missing destination counted as one host | 16B | Corrected, awaiting independent verification |
| DEF-12B4-01 late ARP reverts a newer address | 16B | Corrected, awaiting independent verification |
| DEF-14A1-01 incomplete Suricata alert stored | 16B | Contract reviewed, confirmed as a defect; corrected, awaiting independent verification |
| DEF-11-01 dashboard visibility exception | 16C | Reproduced in a real browser; corrected, awaiting independent verification |
| DEF-12B2-01 failed mode change shown as done | 16C | Reproduced in a real browser; corrected, awaiting independent verification |

Issues of the independent testing framework. They are not defects of the application, and development changes
nothing there:

| ID | State in the register |
|---|---|
| FW-12B3C-01 address classification in synthetic observations | Corrected in the framework |
| FW-12B3C-02 separate SQLite verification connection raised `OperationalError` | Verified in a focused run; the original cause is unresolved |

Together with the weaknesses below, 71 findings and observations are tracked: 12 of the register, 12 of 16A, 8 of
16B, 13 of 16C and 26 of 16D. The last one, OBS-16D-10, was limitation 41 before.

## Weaknesses found during development

| ID | Weakness | State |
|---|---|---|
| DEV-16A-01 | Any `Authorization` header, also an invalid one, switched off the CSRF check of a cookie session | Corrected, awaiting independent verification |
| DEV-16A-02 | Simultaneous confirmations of one action enforced it several times | Corrected, awaiting independent verification |
| DEV-16A-03 | `GET /remediation/pending` returned confirmation tokens | Corrected, awaiting independent verification |
| DEV-16A-04 | The appliance, gateway and other critical targets could be blocked | Corrected, awaiting independent verification |
| DEV-16A-05 | An empty `device_id` or unreadable request body scanned every device | Corrected, awaiting independent verification |
| DEV-16A-06 | Nmap had no execution deadline | Corrected, awaiting independent verification |
| DEV-16A-07 | Failed rollbacks and bridge removals answered 200; unexpected enforcement errors were not audited | Corrected, awaiting independent verification |
| DEV-16A-08 | Invalid remediation parameters gave a 500 | Corrected, awaiting independent verification |
| DEV-16A-09 | A non-ASCII confirmation token gave a 500 | Corrected, awaiting independent verification |
| DEV-16A-10 | A scan could go to an address that another device had taken over | Corrected, awaiting independent verification |
| DEV-16A-11 | A manual scan ignored the ignored and listen-only states | Corrected, awaiting independent verification |
| DEV-16A-12 | A host that Nmap gave up on looked like a device without open ports | Corrected, awaiting independent verification |
| DEV-16B-01 | One unreadable line in a Suricata or Snort log (a number of thousands of digits, extreme nesting) stopped the tick and lost every line read with it | Corrected, awaiting independent verification |
| DEV-16B-02 | The same in the Zeek and Pi-hole/AdGuard readers. Also: one Zeek record that the database cannot hold lost the records stored with it | Corrected in 16B.1, awaiting independent verification |
| DEV-16B-03 | After a restart the engine has forgotten its cooldowns, so a rule with one longer than 900 s can repeat after 900 s | Corrected in 16B.1, awaiting independent verification |
| DEV-16B-04 | SR-09 and SR-28 count malformed destinations as different addresses | Reproduced and corrected in 16B.1, awaiting independent verification. Live capture always writes valid addresses, so no live path is known |
| DEV-16B-05 | An address handed from one device to another within one 15-second write was lost, and two devices claiming one address could both get it | Corrected with DEF-12B4-01, awaiting independent verification |
| DEV-16B-06 | Duplicate suppression of Suricata alerts ignores the generator id (`gid`), so equal signature ids of two generators suppress each other | Found by reading in 16B, reproduced after its final commit `4f71621`, corrected in 16B.1, awaiting independent verification |
| DEV-16B-07 | An ARP frame read late made SR-20 blame the former holder of an address, and the new holder a second time | Found and corrected in 16B.1, awaiting independent verification |
| DEV-16B-08 | ARP probes carry the sender address 0.0.0.0 (RFC 5227). Two devices probing one after the other are reported by SR-20 as two machines claiming one address | Corrected in 16C, awaiting independent verification |
| DEV-16C-01 | Home sessions received rule numbers, techniques, addresses and scan findings from several endpoints; the page only hid them. Includes limitation 11 of 16A | Corrected in 16C, awaiting independent verification |
| DEV-16C-02 | An open event stream kept the mode it started with, and went on after its session had ended | Corrected in 16C, awaiting independent verification |
| DEV-16C-03 | A tab that stayed open noticed neither a mode change elsewhere nor the end of its session. It said "reconnecting" for ever | Corrected in 16C, awaiting independent verification |
| DEV-16C-04 | Failed requests looked like zeros, empty lists, "All quiet" or a healthy appliance, and a reload during a server fault looked like a sign-out | Corrected in 16C, awaiting independent verification |
| DEV-16C-05 | Home offers "Block this device", which always failed with "empty MAC" | Corrected in 16C, awaiting independent verification |
| DEV-16C-06 | Signing out or changing to Home left the open device, technical data and dialogs in the page | Corrected in 16C, awaiting independent verification |
| DEV-16C-07 | A repeated event was announced again, and a late one could bring an old status back | Corrected in 16C, awaiting independent verification |
| DEV-16C-08 | Services that nothing confirmed were shown as reporting, services switched on without their log as off, and refused-record counters nowhere | Corrected in 16C, awaiting independent verification |
| DEV-16C-09 | "You can undo this from the activity log" was shown, but the log had no such control | Corrected in 16C, awaiting independent verification |
| DEV-16C-10 | Home explanations ran facts and assumptions together, and some stated as fact what no rule had measured | Corrected in 16C, awaiting independent verification |
| DEV-16C-11 | On a phone the detection rules page was wider than the screen | Corrected in 16C, awaiting independent verification |
| OBS-16C-01 | SR-20 reports an address that DHCP passes from one device to another (limitation 14) | Lupin approved the correction on 2026-12-30. Corrected in 16D.1 (`d530187`), awaiting independent verification. Cases: `unit/test_address_handover.py` |
| OBS-16C-02 | The display mode was stored for the user, while the API says "applies to this session" | Lupin decided on 2026-12-30: it belongs to the session. Corrected in 16D, awaiting independent verification |
| DEV-16D-01 | The event stream announced a connection that stays open, and the server closed it. Chrome sent the next request over it, which hung for up to 20 seconds | Corrected in 16D, awaiting independent verification |
| DEV-16D-02 | Blocking or slowing down an address had no effect on a transparent bridge: the rules were in a table that bridged frames do not pass unless `br_netfilter` is on. The action was reported as applied | Corrected in 16D, awaiting independent verification |
| DEV-16D-03 | The helper created its socket for the group `root`, so the application could not reach it: with the shipped units no bridge or block command could work | Corrected in 16D, awaiting independent verification |
| DEV-16D-04 | Loading the ruleset again, for example by activating the bridge twice, doubled every rule | Corrected in 16D, awaiting independent verification |
| DEV-16D-05 | A block was accepted and reported as applied without an active bridge (limitation 7) | Corrected in 16D, awaiting independent verification |
| DEV-16D-06 | An interrupted action stayed `executing`, a timed-out one was `failed` even if it took effect, and after a reboot blocks that were gone still counted as applied (limitations 5 and 6). Success was never read back | Corrected in 16D, awaiting independent verification |
| DEV-16D-07 | A website block was reported as applied while no resolver was running | Corrected in 16D, awaiting independent verification |
| DEV-16D-08 | Confirmations of actions and port scans were bound to the user name, or to nobody, not to the login session (limitation 10) | Corrected in 16D, awaiting independent verification |
| DEV-16D-09 | A chosen rate limit was recorded, and one fixed limit applied, shared by all slowed-down devices and for sending only (limitation 8) | Corrected in 16D, awaiting independent verification. The rate is still fixed, now per device and in both directions; any other is refused |
| DEV-16D-10 | The root helper did not check protected targets (limitation 9) | Corrected in 16D, awaiting independent verification |
| DEV-16D-11 | The scanner asked for a SYN scan, which Nmap refuses without root (limitation 12) | Corrected in 16D, awaiting independent verification. Deviates from report 6.6, which names a SYN scan |
| DEV-16D-12 | A migration and the note that it was done were stored separately. A power cut between them left a database that no later start could open | Corrected in 16D, awaiting independent verification |
| DEV-16D-13 | Nothing handled the stop signal of systemd, and the live loop went on after the database was closed | Corrected in 16D, awaiting independent verification |
| DEV-16D-14 | After "unblock", or after undoing one of two equal actions, the other action still counted as applied | Corrected in 16D, awaiting independent verification |
| DEV-16D-15 | The web process of the inline unit had `CAP_NET_ADMIN`, with which it could change interfaces and firewall past the helper | Corrected in 16D, awaiting independent verification |
| DEV-16D-16 | Names in mixed case such as "MacBook" or "OpenWrt" were not recognised, and an Apple TV was taken for a speaker | Corrected in 16D, awaiting independent verification |
| OBS-16D-01 | Monitoring starts before consent is recorded, the text does not name co-owners and co-users, consent cannot be withdrawn, and a new consent overwrites the earlier one (report 6.17, REQ-15) | Lupin approved the policy on 2026-12-30. Corrected in 16D.1 (`d530187`), awaiting independent verification. Cases: `integration/test_consent.py`, `browser/test_consent_banner.py` |
| OBS-16D-02 | The update library has no caller. It accepts an unsigned release when no key is set, checks the signature over a list that it builds itself, and would take an older version as an update. Releases are not signed | Observation, not changed. Updates stay manual; [design](../architecture/UPDATE_DESIGN.md) |
| OBS-16D-03 | A block has no expiry | Observation, not changed. Part of the approved design |
| OBS-16D-04 | Suricata 7.0, which Debian 13 and CI use, is no longer supported by its makers since July 2026. 8.0 has not been tested here | Deferred by Lupin on 2026-12-30. Outstanding requirement |
| OBS-16D-05 | The appliance is served by the development server of Flask. `--production` refuses to start it, and no other server is included | Deferred by Lupin on 2026-12-30. What to verify is in the [update design](../architecture/UPDATE_DESIGN.md) |
| OBS-16D-06 | The shipped unit does not bring the inline bridge up at boot: after a reboot of an inline appliance the network stays interrupted until somebody activates it | Observation, not changed. Proposal in the 16D handover |
| OBS-16D-07 | Pruning at 90 % deletes rows, but SQLite keeps the space, and the logs of the engines are not pruned. Expired login sessions are never deleted | Observation, not changed. Proposal in the 16D handover |
| OBS-16D-08 | A running scan cannot be stopped, and a manual scan of all devices holds its request until it is done | Cancelling a scan deferred by Lupin on 2026-12-30. Outstanding requirement |
| OBS-16D-09 | A database made by a newer version is opened without a warning, and the last commits before a power cut can be lost (WAL, `synchronous=NORMAL`) | Observation, not changed. Proposal in the 16D handover |
| OBS-16D-10 | An Isolation Forest from before Stage 16 trained and scored by itself, with no way to switch it off (limitation 41) | Lupin approved a switch on 2026-12-30. Corrected in the amendment of 16D.1, awaiting independent verification. Cases: `integration/test_anomaly_switch.py` |

## Stage 16B: what changed

**Cooldown.** The engine allows a repeat once `cooldown_s` has elapsed, equality included. Storage
had a fixed window of 900 s that included its last instant. The report does not specify cooldowns.
Lupin chose: each rule's own cooldown decides at every stage. `Detection` now carries the cooldown,
storage waits for that or 900 s, whichever is shorter, and is open again at exactly the boundary.
Sources without a cooldown of their own keep 900 s, now also ending at exactly 900 s.

**SR-26.** An event counts only if `dst_ip` is text and an address one machine can have. Missing,
null, malformed, unspecified, loopback, multicast and broadcast values are left out before they
enter the window, counted in `RuleEngine.incomplete` and logged once. `MetricAggregator` is the only
producer of `port_contact`; it already marked such destinations as not external.

**Addresses.** Migration 006 adds `devices.ip_ts`, the time of the ARP claim. It is additive, and
the previous version runs on the upgraded database. See
[`CAPTURE_AND_TIME.md`](../architecture/CAPTURE_AND_TIME.md#device-addresses).

**Suricata.** Suricata 7.0.8 and 8.0.0 always write `alert.signature_id`, and write addresses for
every IP packet (`output-json-alert.c`, `output-json.c`). A record without them is refused. A packet
that is not IP has neither addresses nor protocol; such an alert is kept, without a device.

## Stage 16B.1: what changed

**Log readers.** Zeek, Pi-hole and AdGuard lines go through the same reader function as Suricata and
Snort lines, which treats every unreadable line as malformed. Zeek records are stored as one batch;
if that fails because of a record, they are stored one by one. Impossible times fall back to the time
of reading. The DNS reader counts `malformed_lines`, and refuses a domain or client that is not text.

**Cooldown after a restart.** When a rule is about to fire and the engine does not remember a last
alert, it asks the alert store for one within the rule's own cooldown. No migration was needed: the
time has always been stored with the alert. Alerts later than now are ignored, and if the store
cannot answer, the rule fires. Storage keeps its window of the rule's cooldown or 900 s, whichever is
shorter, as a safety net. It looks both ways in time, so a longer one would let an alert from a clock
that was a day ahead silence a day of real ones.

**SR-09 and SR-28.** A destination counts if it is a well-formed address other than 0.0.0.0 or `::`.
SR-26 is stricter because it speaks of one machine. A sweep or flood can be aimed at multicast and
broadcast addresses, so those still count here.

**Suricata identity.** The duplicate key and the row id contain the generator id. Generator 1, also
assumed when `gid` is missing, keeps the earlier form, so stored alerts still suppress duplicates.

**SR-20.** The time of the ARP frames decides who claimed an address after whom. All arrival orders of
up to four claims by three machines are tested: none blames a machine that the true order would not,
and none hides a conflict.

## Stage 16C: what changed

**DEV-16B-08.** A frame whose sender address is 0.0.0.0 says that its sender has no address yet. It
is still counted and still shows that the device is there, but it no longer reaches the comparison
of claims behind SR-20. Announcements and real conflicts are judged as before.

**The boundary between the modes.** The contract is the existing one: T-UI-02, the README and the
refusals of the SOC endpoints. No new policy was made; the same rule now holds for every answer.
Fields that are technical are left out, and titles and explanations lose their technical line, codes
and addresses. `GET /api/v1/mitre` is refused in Home like the SOC endpoints. Home acts on a device
by naming it, and the server looks up the address; the protection of critical targets is unchanged.

**Event stream.** Before each event the server checks the session and its mode. It sends
`session.mode` when the mode has changed and `session.ended` before it closes. An open stream does
not count as activity.

**Mode change.** The page changes once the server has confirmed. After a failure or a lost answer it
asks the server which mode the session has, shows that one, and says that nothing was changed.
Answers that were requested in the other mode are dropped.

**Failures.** Every part of the page is loaded, shown and reported on its own. Unknown values are a
dash or a sentence, values already loaded stay with a note since when they are old, and the page
tries again by itself. An error in one part of an event no longer stops the others, and a warning
box that is missing from the page is made again.

**Service states.** `GET /api/v1/services` gives one state for each part: operational, learning,
degraded, unverified, unavailable, disabled or simulated. Operational needs something that shows
that the part works. Records that could not be used make a part degraded for an hour; the counters
stay. Professional gets details, counters and the last error, Home a sentence.

**Explanations.** They are shown under "What SentryPi saw", "What it can mean" and "What you can do".
The wording of SR-01, SR-09, SR-11, SR-13, SR-26, SR-28 and IF-01 was corrected where it claimed more
than was measured. Rules, thresholds and severities are unchanged. Stored alerts keep their text.

## Stage 16D: what changed

**Mode of a session (OBS-16C-02).** Each login session has its own mode under a key of its own in
`app_settings`; no migration. A new session starts in the mode chosen at setup, or Home. Signing in
again in the same browser keeps its mode and ends its earlier session. Sessions from before the update
keep the mode of the user until they choose. The old key is only read, so an earlier version still runs.

**Firewall.** All sets are in the `bridge` table. The ruleset is loaded in one transaction that empties
the rules and keeps the blocked addresses. Undoing a block that is already gone succeeds.

**What "applied" means.** After every change the active rules are read. Only a block that is in them is
`executed`. If they cannot be read it is `uncertain`, which can be undone. After a timeout the rules
decide. At the start, open actions are compared with the rules and corrected, each with an entry of the
actor `system` in the activity log. Nothing is applied again. New states: `uncertain`, `not_in_force`.

**Refused where it would do nothing.** `bridge.enforcement` in `GET /api/v1/status` says `simulated`,
`bridge` or `none`. With `none` the console shows the reason instead of the buttons. Undoing stays possible.

**Confirmation.** The database keeps a digest of the token and the session, not the token. Requests that
wait for confirmation during the update must be made again; they expire after five minutes anyway.

**Scanner.** Without root: `-sT -PS<ports> -sV`. As root: `-sS -sV`, as before.

**Tests that were changed.** `unit/test_lab_runner.py` expected the address sets in the `inet` table, where
they had no effect; it now expects `bridge`. In `integration/test_scan_and_remediation_security.py` the test
of the five-minute limit makes its request for the session of its browser. The browser helper reads the mode
of a session. No assertion was removed.

## Stage 16D.1: what changed

**Consent.** `services/onboarding/consent.py` holds the wording of report 6.17.1, a version number of it, and
every answer. `Application` has one state, listening or not, which follows the answer at start, in every round
and at once when it is given or withdrawn. A change waits for the running round, so nothing reads any more when
the withdrawal is confirmed. Frames that wait are dropped, open rule windows are emptied, and the engines' logs are
read from their end after a new consent. No migration: the answer stays in `app_settings`, and each answer is
also in the activity log.

| Kept apart | Where |
|---|---|
| May this network be monitored | One answer for the appliance |
| May this device be scanned | Every port scan asks; the vulnerability scan leaves out fragile, ignored and new devices |
| What a user may do | Signing in; one role exists |
| Home or Professional | The session. It changes nothing about the other three |

A withdrawal deletes nothing. Recorded data stays under the retention rules that exist; blocks stay in force.

**SR-20.** See the [contract](../architecture/HYBRID_ENFORCEMENT.md#address-conflicts-sr-20-obs-16c-01).
Rules can now name `strong_fields`, `weak_severity` and `weak_name`. Only SR-20 does.

**Tests that were changed.** Tests that recorded consent as `{"consent": True}` now add its version, since the old
form no longer counts. Two tests on live capture give consent first. The case of SR-20 in `unit/test_rules.py`
says that both machines were heard; without that the alert is low, which is the approved change. The smoke test
ticks the box before it accepts.

## Amendment of Stage 16D.1: what changed

**`SENTRYPI_ANOMALY_DETECTION_ENABLED`**, `false` when it is missing. `true`, `1`, `on`, `yes` switch it on and
`false`, `0`, `off`, `no` off, in any case; anything else, also an empty value, stops the start with a message.

| Way to a model | When it is off |
|---|---|
| Every 15 minutes: first training and training again (`Application._tick`) | Not entered, and `AnomalyService.maybe_train` refuses |
| At the start: loading saved models (`Application.start`) | `load_existing` returns before it looks at the file |
| With every snapshot: scoring, and IF-01 (`_train_and_score`) | `score` returns before it looks at a model |
| Notices "training postponed" and "integrity check failed" | Raised only behind those checks |
| Writing a model file, and making the folder | Only behind `maybe_train`, and not at the start |
| Worker thread, API route, command | None exists, and none was added |

The checks are in the service itself, so a new caller cannot get around them, and a service that is made without
the switch is off. Saved models, earlier IF-01 alerts and recorded snapshots stay as they are. The snapshots
and the marks of flagged periods go on, because rules, charts and SR-03 use them. The state is `disabled` in
`GET /api/v1/services`, `off` among the SOC sensors, and `anomaly_detection_enabled` in `GET /api/v1/status`.
No migration, no dependency, no route.

**Tests that were changed.** `unit/test_anomaly.py` switches the service on, and the stub in
`unit/test_overview.py` has the new attribute. No assertion was changed.

## Decisions

| Date (UTC) | Decision by Lupin |
|---|---|
| 2026-12-29 | Each rule's own cooldown decides at every stage, also across restarts |
| 2026-12-29 | Malformed Suricata alerts of IP packets are refused; valid alerts without IP are kept |
| 2026-12-29 | Counters of refused records on the dashboards: Stage 16C |
| 2026-12-29 | Consent of co-owners and co-users: Stage 16D |
| 2026-12-30 | The display mode belongs to a login session, not to the user (OBS-16C-02) |
| 2026-12-30 | SR-20 ignores ARP probes from 0.0.0.0. Ordinary DHCP reassignment stays as it is until Stage 16D |
| 2026-12-30 | Router-assisted enforcement: architecture and design only |
| 2026-12-30 | Consent to monitoring as in the report: implement |
| 2026-12-30 | SR-20: a single change of holder is low, conflicting ownership and protected addresses stay high: implement |
| 2026-12-30 | Scanner: keep the unprivileged connect scan; cancelling a scan is deferred |
| 2026-12-30 | Suricata 8: deferred |
| 2026-12-30 | Production web server (Waitress): deferred |
| 2026-12-30 | Updates: manual and controlled only |
| 2026-12-30 | Isolation Forest: a setting that disables training and scoring, off by default. No other change to it |

## Limitations carried forward

From Stage 16A, all still valid:

1. No Raspberry Pi and no live network. Since 16D the ruleset, the helper and Nmap were also run in
   throwaway network namespaces of the development container; everything else is mock hardware.
2. The gateway is recognised by the default route or observed traffic. With the default route on a
   separate management network and no internet traffic seen, it is unknown: name it in
   `SENTRYPI_PROTECTED_TARGETS`.
3. ~~Consent is recorded once and cannot be withdrawn.~~ Corrected in 16D.1 (OBS-16D-01), awaiting independent verification.
4. Stale addresses are detected only when SentryPi has seen the new holder. (DEF-12B4-01, which could
   store an old address, is now corrected.)
5. ~~An action interrupted by power loss stays `executing`.~~ Corrected in 16D (DEV-16D-06), awaiting independent verification.
6. ~~A timed-out enforcement may have taken effect.~~ Settled by the rules in 16D (DEV-16D-06), awaiting independent verification.
   If they cannot be read either, it is `uncertain`.
7. ~~A block without an active bridge is not refused.~~ Corrected in 16D (DEV-16D-05), awaiting independent verification.
8. ~~The rate limit value is recorded, but not applied.~~ Other rates are refused since 16D (DEV-16D-09), awaiting independent verification.
   There is still only one rate.
9. ~~The root helper does not check whether an address is protected.~~ Corrected in 16D (DEV-16D-10), awaiting independent verification.
   It knows the gateway of its own default route only; limitation 2 applies to it as well.
10. ~~A confirmation is bound to the user name.~~ Corrected in 16D (DEV-16D-08), awaiting independent verification. The activity log names
    the user, not the session: that needs a column.
11. ~~Home mode receives technical details from `scan/run`.~~ Corrected in 16C (DEV-16C-01), awaiting
    independent verification.
12. ~~Nmap's SYN scan is expected to fail with the passive unit's privileges.~~ Confirmed and corrected in 16D
    (DEV-16D-11), awaiting independent verification.

From Stage 16B:

13. Two active devices that swap addresses keep their old ones until one is quiet for 5 minutes.
    The policy on device identity is unchanged.
14. ~~SR-20 reports an address that DHCP passes on as a high alert.~~ It is low since 16D.1 (OBS-16C-01),
    awaiting independent verification.
15. ~~Refused Suricata records are not on the dashboards.~~ Corrected in 16C (DEV-16C-08), awaiting
    independent verification.
16. A backup made after migration 006 is refused by earlier versions, as for every migration.

From Stage 16B.1:

17. A machine that starts with a clock that is behind can hold back a repeated alert until the time is
    set, now for up to the rule's own cooldown instead of 15 minutes. The first alert is stored.
18. A Pi-hole or AdGuard alert is stamped with the time of reading, as before.
19. In a deployment that reads logs, no real malformed record was available. All are hand-written.
20. After the clock is set back by less than 30 seconds, an ARP claim can look late and be ignored for
    that short time.

From Stage 16C:

21. Browser tests ran in Chromium only, with emulated phone screens. No Firefox, Safari or real phone.
22. A tab that was open before an update runs the old script until it is reloaded.
23. `GET /api/v1/geoip/<ip>` and `/threatintel/lookup/<ip>` repeat the address the caller typed in,
    also in Home. The dashboard does not call them in Home.
24. Home explanations are written per rule. They separate observation and possible meaning by heading;
    text written by an optional language model is not checked for that.
25. The counters of an engine count from the start of SentryPi, and "degraded" is forgotten at a restart.
26. A process that SentryPi cannot see is "not confirmed", even if it works.

From Stage 16D:

27. Only traffic that crosses the bridge can be blocked, only by hardware address or IPv4 address, and
    without an expiry. A blocked address does not follow a device to its next address.
28. Until the bridge is active and SentryPi is set up inline, no real block is possible. Router-assisted
    blocking is a proposal.
29. ARP and DHCP of a blocked device still pass, by design.
30. A database that an earlier version left half migrated is not repaired. It is no longer created.
31. The stop signal waits for a running tick and for running jobs, up to about a minute.
32. How often a home device takes a connect scan amiss is not known.
33. The service units were never started under systemd. The group of the helper socket, the rights of the web
    process and the stop signal were each tried by hand with the same settings.
34. The examples behind the recognition figures are written, not recorded, and served to improve it as well.

From Stage 16D.1:

35. After a withdrawal Suricata, Snort, Zeek and a DNS filter go on writing their own logs until the owner
    stops them. SentryPi does not read them.
36. A scan that is running at a withdrawal ends by itself, at the latest at its deadline. Its result is dropped.
37. One signed-in user answers for everybody. SentryPi cannot check that the others agreed.
38. After the update an appliance does not monitor until somebody has answered in the console.
39. Copying an old database file into place by hand, instead of restoring a backup in the console, also
    brings back the answer in it.
40. SR-20: a silent victim at an address that is not protected gives only a low alert, without a push message.
    Repeaters that rewrite hardware addresses can look like a conflict.

Noted while writing the final handover:

41. ~~The Isolation Forest is deferred, but an earlier version of it is part of `afd496b` and runs: it trains by
    itself after 7 days with 500 clean snapshots of a device, and nothing switches it off.~~ Off by default since
    the amendment of 16D.1 (OBS-16D-10), awaiting independent verification. `afd496b` itself has no such switch.

From the amendment of 16D.1:

42. The switch is read at the start. Changing it needs a restart.
43. While it is off, the marks that keep flagged periods out of the clean data are still set, because SR-03 compares
    with those data. After switching it on, a model may be trained at once from data recorded while it was off.
44. The entry page of the console still says that each device "gets its own learned pattern". What remains of that
    without the Isolation Forest is SR-03, which compares a device with its own median. The text was not changed.

## Open decisions

The seven questions of the 16D handover are answered, see "Decisions". Open for later: when to build the
router backend (one migration), who keeps a key for signed releases, and whether recorded data should be
deleted when consent is withdrawn. See also
[`HYBRID_ENFORCEMENT.md`](../architecture/HYBRID_ENFORCEMENT.md) and
[`CAPABILITY_MATRIX.md`](CAPABILITY_MATRIX.md).

## Cumulative inventory since `afd496b`

For the final Stage 16 handover. Keep it complete with every stage.

| Kind | Content |
|---|---|
| Database migrations | `006_device_address_time.sql` (16B): adds `devices.ip_ts`. Runs by itself at start. 16D: none, but each migration is now one transaction |
| Dependencies | None added, removed or updated |
| Configuration | `SENTRYPI_SCAN_NETWORKS`, `SENTRYPI_PROTECTED_TARGETS` (16A), both optional and empty by default. `SENTRYPI_ANOMALY_DETECTION_ENABLED` (16D.1 amendment), `false` by default |
| Rule file | 16D.1: `config/static_rules.yaml`, SR-20 only (`strong_fields`, `weak_severity`, `weak_name`) |
| Dashboards | `src/sentrypi/web/static`: `app.js`, `soc.js`, `index.html`, `css/components.css` (16C); `app.js` (16D); `app.js`, `index.html`, `css/components.css` (16D.1) |
| API | New `GET /api/v1/services`; new stream events `session.mode` and `session.ended`; `alerts/summary` also has `unread`; `remediation/request` accepts a `device_id` without `target` (16C). `bridge.enforcement` in `status`; action states `uncertain` and `not_in_force` (16D). New `POST /api/v1/onboarding/consent/withdraw`; `onboarding/state` has the history; `accepted` must be `true`; `consent` in `status`; capture state `consent_required` (16D.1) |
| CI | Job `e2e` also runs `pytest -m browser`, no skips allowed (16C). Playwright was already used there and is not a dependency of the application |
| Service units, installer, helper | 16D: `sentrypi_helper.py`, `nftables/sentrypi.nft`, `sentrypi-helper.service` (group `sentrypi`, reads `/etc/sentrypi.env`), `sentrypi.service` (no `CAP_NET_ADMIN`). Installer unchanged |

| Files under `src/sentrypi/` | Stages |
|---|---|
| `api/routes.py` | 16A, 16C |
| `settings.py`, `hal/interfaces.py`, `hal/mock/drivers.py`, `hal/real/drivers.py` | 16A |
| `services/bridge/manager.py`, `services/nmap/__init__.py`, `services/vulnscan/scanner.py` | 16A |
| `services/remediation/service.py`, `services/remediation/safeguards.py` (new) | 16A |
| `context.py` | 16A, 16B, 16B.1, 16C |
| `storage/repos.py` | 16A, 16B, 16B.1 |
| `core/models.py`, `services/discovery/registry.py`, `storage/migrations/006_device_address_time.sql` (new) | 16B |
| `services/suricata/adapter.py`, `services/suricata/eve.py` (new) | 16B |
| `services/alerts/pipeline.py`, `services/rules/engine.py` | 16B, 16B.1 |
| `services/capture/aggregator.py` | 16B, 16B.1, 16C |
| `services/zeek/adapter.py`, `services/dns_security/adapter.py` | 16B.1 |
| `api/auth.py`, `api/events.py`, `api/soc.py`, `core/events.py`, `services/llm/templates.py` | 16C |
| `api/plain.py` (new), `services/overview.py` (new) | 16C |
| `web/static/app.js`, `web/static/soc.js`, `web/static/index.html`, `web/static/css/components.css` | 16C |

| Also changed in 16D: `app.py`, `api/auth.py`, `api/events.py`, `api/routes.py`, `context.py`, `hal/interfaces.py`, `hal/passive.py` | 16D |
| `hal/lab/__init__.py`, `hal/mock/drivers.py`, `hal/real/drivers.py`, `services/bridge/manager.py`, `services/discovery/classify.py` | 16D |
| `services/nmap/__init__.py`, `services/remediation/service.py`, `storage/db.py`, `storage/repos.py`, `web/static/app.js` | 16D |

| Also changed in 16D.1: `services/onboarding/consent.py` (new), `services/onboarding/service.py`, `context.py`, `api/routes.py` | 16D.1 |
| `services/capture/aggregator.py`, `services/rules/engine.py`, `services/llm/templates.py`, `services/overview.py` | 16D.1 |
| `services/vulnscan/scanner.py`, `services/nmap/__init__.py`, `web/static/app.js`, `web/static/index.html` | 16D.1 |

| Also changed in the amendment: `settings.py`, `context.py`, `api/soc.py`, `services/overview.py`, `services/anomaly/service.py` | 16D.1 |

| Other files | Stages |
|---|---|
| `.env.example`, `SECURITY.md`, `scripts/gen_reference_docs.py`, `docs/development/CONFIGURATION.md` | 16A |
| `docs/development/API_REFERENCE.md` | 16A, 16C |
| `CHANGELOG.md`, `docs/STATUS.md` | 16A, 16B, 16B.1, 16C |
| `pyproject.toml` (test marker only), `.github/workflows/ci.yml`, `docs/development/TESTING.md`, `docs/development/CI_CD.md`, `docs/architecture/SOC.md` | 16C |
| `docs/README.md` | 16B |
| `docs/architecture/ARCHITECTURE.md`, `docs/architecture/CAPTURE_AND_TIME.md` | 16B, 16B.1 |
| `docs/architecture/HYBRID_ENFORCEMENT.md`, `docs/development/CAPABILITY_MATRIX.md` (new), `docs/README.md`, `docs/ui/AUDIT.md`, `deploy/README.md`, `CHANGELOG.md`, `docs/STATUS.md` | 16D |
| `docs/architecture/UPDATE_DESIGN.md` (new), `config/static_rules.yaml`, `SECURITY.md`, `docs/architecture/ARCHITECTURE.md`, `docs/development/API_REFERENCE.md`, `scripts/gen_reference_docs.py`, `scripts/e2e_dashboard_smoke.py` | 16D.1 |
| `deploy/passive.env.example`, `.env.example`, `README.md`, `docs/development/CONFIGURATION.md` | 16D.1 amendment |
| this file | 16B, 16B.1, 16C, 16D, 16D.1 |

| New tests | Cases | Stage |
|---|---|---|
| `integration/test_scan_and_remediation_security.py`, `unit/test_security_safeguards.py` | 150 | 16A |
| `unit/test_alert_cooldown.py`, `unit/test_repeated_address_rule.py`, `unit/test_device_address_order.py`, `unit/test_eve_contract.py`, `integration/test_core_corrections.py` | 317 | 16B |
| `unit/test_log_recovery.py`, `unit/test_cooldown_restart.py`, `unit/test_distinct_address_rules.py`, `unit/test_signature_identity.py`, `unit/test_arp_conflict_order.py` | 295 | 16B.1 |
| `unit/test_arp_probes.py`, `unit/test_overview.py`, `unit/test_plain.py`, `integration/test_home_contract.py` | 75 | 16C |
| `browser/` (real Chromium, `pytest -m browser`) | 100 | 16C |
| `integration/test_session_mode.py`, `unit/test_enforcement_truth.py`, `unit/test_interruptions.py`, and new cases in `unit/test_helper.py`, `unit/test_passive_identity.py` | 97 | 16D |
| `browser/test_two_sessions.py`, `browser/test_blocking_state.py` | 12 | 16D |
| `integration/test_live_enforcement.py` (kernel bridge, `pytest -m lab`) | 5 | 16D |

| `integration/test_consent.py`, `unit/test_address_handover.py`, one case in `unit/test_overview.py` | 63 | 16D.1 |
| `browser/test_consent_banner.py` | 8 | 16D.1 |
| One case in `integration/test_live_network.py` (`pytest -m lab`) | 1 | 16D.1 |
| `integration/test_anomaly_switch.py`, one case in `unit/test_overview.py` | 24 | 16D.1 amendment |
| Two cases in `browser/test_professional.py` | 2 | 16D.1 amendment |

Tests that existed at `afd496b` and were changed: `unit/test_lab_runner.py` (16D), and for consent or SR-20
`unit/test_rules.py`, `unit/test_restart_and_clock.py`, `unit/test_visibility.py`, `unit/test_scheduled_jobs.py`,
`integration/test_api.py`, `integration/test_live_network.py` (16D.1). Reasons are given under each stage.

## Independent acceptance criteria for the amendment of Stage 16D.1

1. Without the setting, with `false` and after a restart: a device with more than 500 clean snapshots over more
   than 7 days gets no model, and no IF-01 alert appears. With `true` the same data do train one.
2. A saved model keeps its hash and its time over a start, a day of traffic and a stop.
3. SR rules, engine records, snapshots, discovery, consent and both dashboards work as before.
4. Both dashboards show "Learning what is normal" or "Behaviour learning" as off.
5. An unclear value stops the start.

## Independent acceptance criteria for Stage 16D.1

1. A new installation and an upgraded one, on a disposable network: no capture socket is open and no device
   appears before consent, whatever is asked over the API.
2. Withdraw it while traffic flows: the socket is closed, nothing new is stored, scans are refused, and records
   an engine wrote meanwhile are not read after a new consent.
3. Neither a restart, a change of mode, a second session nor a restored backup brings consent back.
4. Every answer is in the activity log with user and time, and the chain is intact.
5. Pass an address on once: one low SR-20. Let the first machine speak again: a high one, also within the cooldown.
6. Claim the gateway's address once: high.

## Independent acceptance criteria for Stage 16D

1. Two browsers with separate sessions: a change of mode in one does not change the other, over HTTP and
   on the stream. Two tabs of one session follow each other.
2. On a throwaway kernel bridge without `br_netfilter`, with the shipped ruleset and helper: a blocked IPv4
   or hardware address no longer passes, passes again after undoing, and loading the ruleset twice leaves
   the number of rules and the blocked addresses as they were.
3. Without an active bridge a block is refused with the reason, over the API and in both consoles.
4. Let the helper accept a block and not apply it: the action is not `executed`. Break the reading of the
   rules: it is `uncertain`. Kill the application in between: after the start the state agrees with the rules.
5. A second session of the same user cannot confirm an action or a port scan of the first.
6. Ask the helper directly to block its own address, its gateway or a listed target: refused.
7. As a user without root, a scan of a disposable host with a known open port finds it.
8. Interrupt a migration: the next start finishes it.
9. `systemctl stop` ends the application with exit code 0 and an empty write-ahead log.

## Independent acceptance criteria for Stage 16C

Against a disposable appliance on mock hardware, in a real browser, in both modes:

1. Remove `#visibility-note` from the page and let status events arrive: no exception, the other
   values go on updating, and a warning about capture still appears.
2. Answer `POST /settings/mode` with 503, break the connection, delay it past 10 s, or expire the
   session: the page shows the mode that the server has and says that nothing was changed.
3. Change the mode or sign out in one tab: the other tab follows, and its stream carries nothing
   technical to a Home session and nothing at all to an ended one.
4. Read every GET answer and the stream of a Home session: no rule, technique or CVE number and no
   IP or hardware address, except the address typed into limitation 23's endpoints.
5. Let requests fail: no zero, empty list, "All quiet" or healthy state stands for an unknown value.
6. Give Suricata an alert without addresses and the DNS filter an unreadable line: both counters rise
   in Professional, and neither part is shown as working in Home.
7. Two devices probing one address with sender 0.0.0.0 raise no SR-20; two announcing it do.

**Before a deployment, once approved:** make a backup before the first start, because earlier versions
refuse a backup made after migration 006. For a rollback, the previous code runs on the migrated
database. Set `SENTRYPI_PROTECTED_TARGETS` where the gateway cannot be recognised (limitation 2).
