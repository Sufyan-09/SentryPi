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
| 16C | the commits after `295b5e3` on the same branch | Dashboard corrections, and DEV-16B-08 |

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
| OBS-16C-01 | SR-20 reports an address that DHCP passes from one device to another (limitation 14) | Observation. A change of detection policy, deferred to 16D |
| OBS-16C-02 | The display mode is stored for the user, while the API says "applies to this session". Changing it changes every session of that user | Observation. Not changed: which of the two is intended is Lupin's decision |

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

## Decisions

| Date (UTC) | Decision by Lupin |
|---|---|
| 2026-12-29 | Each rule's own cooldown decides at every stage, also across restarts |
| 2026-12-29 | Malformed Suricata alerts of IP packets are refused; valid alerts without IP are kept |
| 2026-12-29 | Counters of refused records on the dashboards: Stage 16C |
| 2026-12-29 | Consent of co-owners and co-users: Stage 16D |
| 2026-12-30 | SR-20 ignores ARP probes from 0.0.0.0. Ordinary DHCP reassignment stays as it is until Stage 16D |

## Limitations carried forward

From Stage 16A, all still valid:

1. Mock hardware only. No real Nmap scan, nftables change or helper call was made.
2. The gateway is recognised by the default route or observed traffic. With the default route on a
   separate management network and no internet traffic seen, it is unknown: name it in
   `SENTRYPI_PROTECTED_TARGETS`.
3. Consent is recorded once and cannot be withdrawn.
4. Stale addresses are detected only when SentryPi has seen the new holder. (DEF-12B4-01, which could
   store an old address, is now corrected.)
5. An action interrupted by power loss stays `executing`; its outcome is not in the audit log.
6. A timed-out enforcement may have taken effect.
7. A block without an active bridge is not refused by the application in an inline placement.
8. The rate limit value is recorded, but the shipped rules apply one fixed ceiling.
9. The root helper checks the form of an address, not whether it is protected.
10. A confirmation is bound to the user name, not to one browser session.
11. ~~Home mode receives technical details from `scan/run`.~~ Corrected in 16C (DEV-16C-01), awaiting
    independent verification.
12. Nmap's SYN scan is expected to fail with the passive unit's privileges. Not tested.

From Stage 16B:

13. Two active devices that swap addresses keep their old ones until one is quiet for 5 minutes.
    The policy on device identity is unchanged.
14. (OBS-16C-01) SR-20 still reports an address that passes from one device to another in the ordinary way, for
    example by DHCP. Only the order of reading was corrected (DEV-16B-07).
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

## Open decisions

* OBS-16C-02: whether the display mode belongs to the user or to one session.
* Consent wording (REQ-15): the report names co-owners and co-users, the application says "own or
  administer this network". Assigned to Stage 16D.

## Cumulative inventory since `afd496b`

For the final Stage 16 handover. Keep it complete with every stage.

| Kind | Content |
|---|---|
| Database migrations | `006_device_address_time.sql` (16B): adds `devices.ip_ts`. Runs by itself at start |
| Dependencies | None added, removed or updated |
| Configuration | `SENTRYPI_SCAN_NETWORKS`, `SENTRYPI_PROTECTED_TARGETS` (16A), both optional and empty by default |
| Rule file | Unchanged: `config/static_rules.yaml` |
| Dashboards | `src/sentrypi/web/static`: `app.js`, `soc.js`, `index.html`, `css/components.css` (16C) |
| API | New `GET /api/v1/services`; new stream events `session.mode` and `session.ended`; `alerts/summary` also has `unread`; `remediation/request` accepts a `device_id` without `target` (16C) |
| CI | Job `e2e` also runs `pytest -m browser`, no skips allowed (16C). Playwright was already used there and is not a dependency of the application |
| Service units, installer, helper | Unchanged: `deploy/` |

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

| Other files | Stages |
|---|---|
| `.env.example`, `SECURITY.md`, `scripts/gen_reference_docs.py`, `docs/development/CONFIGURATION.md` | 16A |
| `docs/development/API_REFERENCE.md` | 16A, 16C |
| `CHANGELOG.md`, `docs/STATUS.md` | 16A, 16B, 16B.1, 16C |
| `pyproject.toml` (test marker only), `.github/workflows/ci.yml`, `docs/development/TESTING.md`, `docs/development/CI_CD.md`, `docs/architecture/SOC.md` | 16C |
| `docs/README.md` | 16B |
| `docs/architecture/ARCHITECTURE.md`, `docs/architecture/CAPTURE_AND_TIME.md` | 16B, 16B.1 |
| this file | 16B, 16B.1, 16C |

| New tests | Cases | Stage |
|---|---|---|
| `integration/test_scan_and_remediation_security.py`, `unit/test_security_safeguards.py` | 150 | 16A |
| `unit/test_alert_cooldown.py`, `unit/test_repeated_address_rule.py`, `unit/test_device_address_order.py`, `unit/test_eve_contract.py`, `integration/test_core_corrections.py` | 317 | 16B |
| `unit/test_log_recovery.py`, `unit/test_cooldown_restart.py`, `unit/test_distinct_address_rules.py`, `unit/test_signature_identity.py`, `unit/test_arp_conflict_order.py` | 295 | 16B.1 |
| `unit/test_arp_probes.py`, `unit/test_overview.py`, `unit/test_plain.py`, `integration/test_home_contract.py` | 75 | 16C |
| `browser/` (real Chromium, `pytest -m browser`) | 100 | 16C |

No test that existed at `afd496b` was changed.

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
